#![no_std]

pub mod raw {
    pub struct Handle;
    pub fn secret() {}
}

pub use raw::Handle;
pub fn provide() -> Record {
    Record { value: 1 }
}

#[derive(Clone, Default)]
pub struct Record {
    pub value: usize,
}

pub enum Token {
    Unit,
    Tuple(usize),
    Named { value: usize },
}

pub fn freestanding(value: &str) {
    core::mem::drop(value.len());
}

pub trait Admitted {
    fn make() -> Self;
}

pub trait Other {
    fn make() -> Self;
}

impl Admitted for Record {
    fn make() -> Self {
        Self { value: 2 }
    }
}

impl Other for Record {
    fn make() -> Self {
        Self { value: 3 }
    }
}

pub fn implicit_core(value: usize) {
    drop(value);
}

trait PrivateMaker {
    fn make() -> Self;
}
impl PrivateMaker for Record {
    fn make() -> Self {
        Self { value: 4 }
    }
}
