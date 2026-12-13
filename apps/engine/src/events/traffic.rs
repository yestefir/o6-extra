//! Per-replica response-header timing. Only configured labels enter the buckets.
use super::*;
use std::sync::Weak;

pub const MS: [u64; 12] = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000];

#[derive(Default)]
pub struct Registry(Mutex<BTreeMap<String, Weak<Window>>>);

#[derive(Default)]
pub struct Window(Mutex<BTreeMap<i64, BTreeMap<String, Counters>>>);

#[derive(Default, Clone, Serialize)]
struct Counters {
    requests: u64,
    client_errors: u64,
    server_errors: u64,
    latency: [u64; MS.len() + 1],
}

pub fn endpoint<'a>(prefixes: &'a [String], path: &str) -> &'a str {
    prefixes
        .iter()
        .map(String::as_str)
        .filter(|prefix| {
            path.strip_prefix(*prefix)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        })
        .max_by_key(|prefix| prefix.len())
        .unwrap_or("other")
}

fn minute() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp() / 60
}

impl Registry {
    pub fn for_site(&self, site: &str) -> Arc<Window> {
        let mut sites = self.0.lock().unwrap_or_else(|err| err.into_inner());
        sites.retain(|_, window| window.strong_count() > 0);
        if let Some(window) = sites.get(site).and_then(Weak::upgrade) {
            return window;
        }
        let window = Arc::new(Window::default());
        sites.insert(site.to_owned(), Arc::downgrade(&window));
        window
    }

    pub fn snapshot(&self, site: Option<&str>, minutes: i64) -> Value {
        let now = minute();
        let windows: Vec<_> = self
            .0
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .filter(|(name, _)| site.is_none_or(|site| name.as_str() == site))
            .filter_map(|(name, window)| Some((name.clone(), window.upgrade()?)))
            .collect();
        let mut sites = BTreeMap::new();
        for (name, window) in windows {
            let buckets: BTreeMap<_, _> = window
                .0
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .range((now + 1 - minutes)..=now)
                .map(|(minute, rows)| (*minute, rows.clone()))
                .collect();
            sites.insert(name, buckets);
        }
        json!({"minute": now, "minutes": minutes, "latency_ms": MS, "sites": sites})
    }
}

impl Window {
    pub fn record(&self, label: &str, status: u16, elapsed: Duration) {
        let now = minute();
        let mut buckets = self.0.lock().unwrap_or_else(|err| err.into_inner());
        while buckets
            .first_key_value()
            .is_some_and(|(time, _)| *time <= now - 60)
        {
            buckets.pop_first();
        }
        while buckets
            .last_key_value()
            .is_some_and(|(time, _)| *time > now)
        {
            buckets.pop_last();
        }
        let rows = buckets.entry(now).or_default();
        // Bound cardinality even across multiple profile changes in one minute.
        let label = if rows.len() >= 32 + usize::from(rows.contains_key("other"))
            && !rows.contains_key(label)
        {
            "other"
        } else {
            label
        };
        if !rows.contains_key(label) {
            rows.insert(label.to_owned(), Counters::default());
        }
        let counters = rows.get_mut(label).expect("registered endpoint");
        counters.requests += 1;
        counters.client_errors += u64::from((400..500).contains(&status));
        counters.server_errors += u64::from(status >= 500);
        let index = MS.partition_point(|ms| Duration::from_millis(*ms) < elapsed);
        counters.latency[index] += 1;
    }
}
