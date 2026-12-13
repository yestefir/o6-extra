use std::{
    collections::BTreeMap,
    fmt::Write,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX_COUNTER_SERIES: usize = 256;

pub(super) struct PluginMetrics {
    pub id: String,
    pub errors: AtomicU64,
    rejected_series: AtomicU64,
    counters: Mutex<BTreeMap<(String, String), u64>>,
}

impl PluginMetrics {
    pub fn new(id: &str) -> Self {
        Self {
            id: id.into(),
            errors: AtomicU64::new(0),
            rejected_series: AtomicU64::new(0),
            counters: Mutex::default(),
        }
    }

    pub fn increment(&self, site: &str, names: impl Iterator<Item = String>) {
        let mut series = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        for name in names {
            let key = (site.to_owned(), name);
            if let Some(count) = series.get_mut(&key) {
                *count = count.saturating_add(1);
            } else if series.len() < MAX_COUNTER_SERIES {
                series.insert(key, 1);
            } else {
                self.rejected_series.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub(super) fn valid_counter_name(name: &str) -> bool {
    name.len() <= 64
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

pub(super) struct Metrics {
    pub dropped: AtomicU64,
    pub plugins: Vec<Arc<PluginMetrics>>,
}

impl Metrics {
    pub fn render(&self, output: &mut String) {
        output.push_str(
            "# TYPE waf_plugin_events_dropped_total counter\n\
             # TYPE waf_plugin_active gauge\n\
             # TYPE waf_plugin_errors_total counter\n\
             # TYPE waf_plugin_counter_increments_rejected_total counter\n\
             # TYPE waf_plugin_counter_total counter\n",
        );
        let _ = writeln!(
            output,
            "waf_plugin_events_dropped_total {}",
            self.dropped.load(Ordering::Relaxed)
        );
        for plugin in &self.plugins {
            let id = &plugin.id;
            let errors = plugin.errors.load(Ordering::Relaxed);
            let _ = writeln!(
                output,
                "waf_plugin_active{{plugin=\"{id}\"}} {}",
                u8::from(errors == 0)
            );
            let _ = writeln!(
                output,
                "waf_plugin_errors_total{{plugin=\"{id}\"}} {errors}"
            );
            let _ = writeln!(
                output,
                "waf_plugin_counter_increments_rejected_total{{plugin=\"{id}\"}} {}",
                plugin.rejected_series.load(Ordering::Relaxed)
            );
            let counters = plugin
                .counters
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for ((site, name), count) in counters.iter() {
                let site = site
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n");
                let _ = writeln!(
                    output,
                    "waf_plugin_counter_total{{plugin=\"{id}\",site=\"{site}\",counter=\"{name}\"}} {count}"
                );
            }
        }
    }
}
