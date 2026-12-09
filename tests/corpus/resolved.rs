pub mod origin {
    pub fn ping() {}
}

pub mod facade {
    pub use crate::origin::ping as call;
}

pub fn work() {
    facade::call();
}
