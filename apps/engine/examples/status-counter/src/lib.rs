wit_bindgen::generate!({ path: "../../wit", world: "observer" });

use exports::webxtra::plugins::handler::{Guest, ResponseEvent};
use webxtra::plugins::metrics;

struct StatusCounter;

impl Guest for StatusCounter {
    fn on_response_ready(event: ResponseEvent) {
        if (500..600).contains(&event.status) {
            metrics::increment_counter("server_errors");
        }
    }
}

export!(StatusCounter);
