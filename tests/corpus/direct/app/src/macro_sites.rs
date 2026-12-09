macro_rules! site_probe {
    (ty) => { usize };
    (pat) => { 0 };
    (empty) => {};
}

pub type Bytes = site_probe!(ty);

pub fn matches_zero(value: usize) -> bool {
    match value {
        site_probe!(pat) => true,
        _ => false,
    }
}

pub fn lexical(value: String) {
    use std::mem::drop as release;
    release(value);
}

pub fn explicit_core(value: String) {
    use core::mem::drop as release;
    release(value);
}

pub fn glob(value: String) {
    use std::mem::*;
    drop(value);
}

pub fn shadowed(value: String) {
    use std::mem::*;
    {
        use core::mem::drop;
        drop(value);
    }
}
