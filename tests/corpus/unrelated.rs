pub mod origin {
    pub fn ping() {}
}

pub mod facade {
    pub use crate::origin::ping as call;
}

pub mod other {
    pub fn ping() {}
}

pub fn work() {
    other::ping();
}
