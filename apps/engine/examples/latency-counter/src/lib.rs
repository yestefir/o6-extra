wit_bindgen::generate!({ path: "../../wit", world: "observer" });

use exports::o6_extra::plugins::handler::{Guest, ResponseEvent};
use o6_extra::plugins::metrics;

struct LatencyCounter;

impl Guest for LatencyCounter {
    fn on_response_ready(event: ResponseEvent) {
        let bucket = match event.elapsed_ms {
            0..=99 => "under_100ms",
            100..=499 => "from_100_to_499ms",
            _ => "at_least_500ms",
        };
        metrics::increment_counter(bucket);
    }
}

export!(LatencyCounter);
