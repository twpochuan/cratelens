use derive_usage::{Inspect, Used};

const LIMIT: usize = 1;

struct AppReceiver;
impl Inspect for AppReceiver {
    fn inspect(&self) {}
}

struct ConversionInput;
impl From<ConversionInput> for String {
    fn from(_: ConversionInput) -> Self {
        String::new()
    }
}

fn main() {
    let _ = Used { value: LIMIT };
    let _ = AppReceiver;
}
