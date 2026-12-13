use super::*;

#[test]
fn startup_skips_rejected_files_but_check_reports_them() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("ignored.txt"), "not a plugin").unwrap();
    assert!(load(Some(dir.path()), true).unwrap().is_empty());

    fs::write(dir.path().join("broken.wasm"), "not a component").unwrap();
    assert!(load(Some(dir.path()), false).unwrap().is_empty());
    let Err(error) = load(Some(dir.path()), true) else {
        panic!("configuration check accepted an invalid component");
    };
    assert!(error.contains("1 Wasm plugin(s) rejected"));
}

#[test]
fn full_queue_drops_event_without_changing_the_queued_response() {
    let (queue, mut events) = mpsc::channel(1);
    let publisher = Publisher {
        queue,
        metrics: Metrics {
            dropped: 0.into(),
            plugins: Vec::new(),
        },
    };
    publisher.response_ready("default", "GET", 503, Duration::from_millis(38));
    publisher.response_ready("default", "HEAD", 200, Duration::from_millis(1));

    let event = events.try_recv().unwrap();
    assert_eq!(event.site, "default");
    assert_eq!(event.method, "GET");
    assert_eq!(event.status, 503);
    assert_eq!(event.elapsed_ms, 38);
    assert!(events.try_recv().is_err());
    assert_eq!(publisher.metrics.dropped.load(Ordering::Relaxed), 1);
}

#[test]
fn counter_names_and_series_are_bounded_and_site_labels_are_escaped() {
    assert!(valid_counter_name("server_errors"));
    assert!(!valid_counter_name("server-errors"));
    assert!(!valid_counter_name(&"a".repeat(65)));

    let plugin = Arc::new(PluginMetrics::new("status-counter"));
    let site = "site\"with\\new\nline";
    plugin.increment(site, (0..300).map(|i| format!("error_{i}")));
    plugin.increment(site, ["error_0".into()].into_iter());
    let metrics = Metrics {
        dropped: 0.into(),
        plugins: vec![plugin],
    };
    let mut output = String::new();
    metrics.render(&mut output);
    assert_eq!(
        output
            .lines()
            .filter(|line| line.starts_with("waf_plugin_counter_total{"))
            .count(),
        256,
    );
    assert!(output.contains(r#"site="site\"with\\new\nline",counter="error_0"} 2"#));
    assert!(
        output
            .contains("waf_plugin_counter_increments_rejected_total{plugin=\"status-counter\"} 44")
    );
}

#[tokio::test]
async fn example_component_processes_response_events() {
    let Some(component) = std::env::var_os("WAF_TEST_PLUGIN_COMPONENT") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    fs::copy(component, dir.path().join("status-counter.wasm")).unwrap();
    let latency = std::env::var_os("WAF_TEST_LATENCY_COMPONENT");
    if let Some(component) = &latency {
        fs::copy(component, dir.path().join("latency-counter.wasm")).unwrap();
    }
    let plugins = load(Some(dir.path()), true).unwrap();
    assert_eq!(plugins.len(), 1 + usize::from(latency.is_some()));
    let (publisher, worker) = start(plugins);
    let publisher = publisher.unwrap();
    for ms in [99, 100, 499] {
        publisher.response_ready("example", "GET", 200, Duration::from_millis(ms));
    }
    publisher.response_ready("example", "GET", 503, Duration::from_millis(500));
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut output = String::new();
            publisher.render_metrics(&mut output);
            let counted = |plugin: &str, counter: &str, count: u64| {
                let expected = format!(
                    "waf_plugin_counter_total{{plugin=\"{plugin}\",site=\"example\",counter=\"{counter}\"}} {count}"
                );
                output.lines().any(|line| line == expected)
            };
            if counted("status-counter", "server_errors", 1)
                && (latency.is_none()
                    || (counted("latency-counter", "under_100ms", 1)
                        && counted("latency-counter", "from_100_to_499ms", 2)
                        && counted("latency-counter", "at_least_500ms", 1)))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    worker.unwrap().stop().await.unwrap();
}
