use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{
    runtime::Handle,
    sync::mpsc,
    task::{JoinError, JoinHandle},
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{info, warn};
use wasmtime::{
    Config, Engine, Store, StoreLimits, StoreLimitsBuilder,
    component::{Component, Linker, bindgen},
};

mod metrics;
#[cfg(test)]
mod tests;
use metrics::{Metrics, PluginMetrics, valid_counter_name};

bindgen!({ path: "wit", world: "observer" });

use exports::o6_extra::plugins::handler::ResponseEvent;
use o6_extra::plugins::metrics::Host;

const MAX_PLUGINS: usize = 16;
const MAX_COMPONENT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MEMORY_BYTES: usize = 8 * 1024 * 1024;
const FUEL_PER_EVENT: u64 = 250_000;
const MAX_INCREMENTS_PER_EVENT: usize = 16;
const QUEUE_CAPACITY: usize = 256;
const MAX_SITE_BYTES: usize = 256;
const MAX_METHOD_BYTES: usize = 64;

pub struct Publisher {
    queue: mpsc::Sender<ResponseEvent>,
    metrics: Metrics,
}

impl Publisher {
    pub fn response_ready(&self, site: &str, method: &str, status: u16, elapsed: Duration) {
        if site.len() <= MAX_SITE_BYTES
            && method.len() <= MAX_METHOD_BYTES
            && let Ok(permit) = self.queue.try_reserve()
        {
            permit.send(ResponseEvent {
                site: site.into(),
                method: method.into(),
                status,
                elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
            });
        } else {
            self.metrics.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn render_metrics(&self, output: &mut String) {
        self.metrics.render(output);
    }
}

pub struct Worker {
    stop: DropGuard,
    task: JoinHandle<()>,
}

impl Worker {
    pub async fn stop(self) -> Result<(), JoinError> {
        self.stop.disarm().cancel();
        self.task.await
    }
}

pub fn start(mut plugins: Vec<Plugin>) -> (Option<Arc<Publisher>>, Option<Worker>) {
    if plugins.is_empty() {
        return (None, None);
    }
    let (queue, mut events) = mpsc::channel(QUEUE_CAPACITY);
    let publisher = Arc::new(Publisher {
        queue,
        metrics: Metrics {
            dropped: 0.into(),
            plugins: plugins
                .iter()
                .map(|plugin| plugin.metrics.clone())
                .collect(),
        },
    });
    let stop = CancellationToken::new();
    let worker_stop = stop.clone();
    let runtime = Handle::current();
    let task = tokio::task::spawn_blocking(move || {
        runtime.block_on(async {
            loop {
                let event = tokio::select! {
                    biased;
                    () = worker_stop.cancelled() => break,
                    event = events.recv() => event,
                };
                let Some(event) = event else { break };
                plugins.retain_mut(|plugin| {
                    if !worker_stop.is_cancelled() {
                        return plugin.observe(&event);
                    }
                    true
                });
                if plugins.is_empty() {
                    break;
                }
            }
        });
    });
    (
        Some(publisher),
        Some(Worker {
            stop: stop.drop_guard(),
            task,
        }),
    )
}

pub fn load(dir: Option<&Path>, check: bool) -> Result<Vec<Plugin>, String> {
    let Some(dir) = dir else {
        return Ok(Vec::new());
    };
    match load_directory(dir) {
        Ok((_, rejected)) if check && rejected > 0 => Err(format!(
            "{rejected} Wasm plugin(s) rejected in {}",
            dir.display()
        )),
        Ok((plugins, _)) => Ok(plugins),
        Err(error) if check => Err(format!("plugin directory {}: {error:#}", dir.display())),
        Err(error) => {
            warn!(directory = %dir.display(), error = %format_args!("{error:#}"), "Wasm plugin directory unavailable");
            Ok(Vec::new())
        }
    }
}

fn load_directory(dir: &Path) -> wasmtime::Result<(Vec<Plugin>, usize)> {
    let mut entries = fs::read_dir(dir)?
        .filter_map(|entry| match entry {
            Ok(entry) if entry.path().extension().is_some_and(|ext| ext == "wasm") => {
                Some(Ok(entry))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if entries.is_empty() {
        return Ok((Vec::new(), 0));
    }
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut config = Config::new();
    config.consume_fuel(true).max_wasm_stack(256 * 1024);
    let engine = Engine::new(&config)?;
    let mut linker = Linker::new(&engine);
    Observer::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |state| state)?;
    let mut loaded = Vec::new();
    let mut rejected = 0;
    for entry in entries {
        let path = entry.path();
        let result = if loaded.len() == MAX_PLUGINS {
            Err(wasmtime::format_err!(
                "maximum of {MAX_PLUGINS} plugins reached"
            ))
        } else {
            Plugin::load(&engine, &linker, &entry, &path)
        };
        match result {
            Ok(plugin) => {
                info!(plugin = %plugin.metrics.id, "Wasm plugin loaded");
                loaded.push(plugin);
            }
            Err(error) => {
                rejected += 1;
                warn!(file = %path.display(), error = %format_args!("{error:#}"), "Wasm plugin rejected");
            }
        }
    }
    Ok((loaded, rejected))
}

#[derive(Default)]
struct PluginState {
    limits: StoreLimits,
    increments: Vec<String>,
}

impl Host for PluginState {
    fn increment_counter(&mut self, name: String) {
        if self.increments.len() < MAX_INCREMENTS_PER_EVENT && valid_counter_name(&name) {
            self.increments.push(name);
        }
    }
}

pub struct Plugin {
    observer: Observer,
    store: Store<PluginState>,
    metrics: Arc<PluginMetrics>,
}

impl Plugin {
    fn load(
        engine: &Engine,
        linker: &Linker<PluginState>,
        entry: &fs::DirEntry,
        path: &Path,
    ) -> wasmtime::Result<Self> {
        let id = path
            .file_stem()
            .and_then(|name| name.to_str())
            .filter(|name| waf::module::valid_id(name))
            .ok_or_else(|| wasmtime::format_err!("invalid plugin file name"))?;
        if !entry.file_type()?.is_file() {
            wasmtime::bail!("plugin must be a regular file");
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_COMPONENT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_COMPONENT_BYTES {
            wasmtime::bail!("plugin exceeds the {MAX_COMPONENT_BYTES}-byte limit");
        }

        let component = Component::new(engine, bytes)?;
        let mut store = Store::new(
            engine,
            PluginState {
                limits: StoreLimitsBuilder::new()
                    .memory_size(MAX_MEMORY_BYTES)
                    .memories(1)
                    .table_elements(1_024)
                    .tables(4)
                    .instances(8)
                    .trap_on_grow_failure(true)
                    .build(),
                increments: Vec::new(),
            },
        );
        store.limiter(|state| &mut state.limits);
        store.set_hostcall_fuel(256);
        store.set_fuel(FUEL_PER_EVENT)?;
        let observer = Observer::instantiate(&mut store, &component, linker)?;
        store.data_mut().increments.clear();
        Ok(Self {
            observer,
            store,
            metrics: Arc::new(PluginMetrics::new(id)),
        })
    }

    /// A trap can invalidate the component instance. Retire it for this run.
    fn observe(&mut self, event: &ResponseEvent) -> bool {
        let result = self.store.set_fuel(FUEL_PER_EVENT).and_then(|()| {
            self.observer
                .o6_extra_plugins_handler()
                .call_on_response_ready(&mut self.store, event)
        });
        match result {
            Ok(()) => {
                let increments = &mut self.store.data_mut().increments;
                if !increments.is_empty() {
                    self.metrics.increment(&event.site, increments.drain(..));
                }
                true
            }
            Err(error) => {
                self.metrics.errors.fetch_add(1, Ordering::Relaxed);
                warn!(plugin = %self.metrics.id, error = %format_args!("{error:#}"), "Wasm plugin stopped after callback failure");
                false
            }
        }
    }
}
