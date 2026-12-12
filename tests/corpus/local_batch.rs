pub mod infra {
    pub fn write(_: u8) {}
}
macro_rules! batch {
    (split) => {{
        #[cfg(test)]
        crate::infra::write(1);
        #[cfg(not(test))]
        crate::infra::write(2);
    }};
    (guarded: $($guard:meta),+) => {{
        $(#[cfg_attr(all(), allow(unused))] #[cfg(all($guard))] crate::infra::write(1);)+
    }};
    (conditional: $guard:meta) => {{ #[cfg_attr(test, cfg($guard))] crate::infra::write(1); }};
    ($($value:expr),+) => {{ $(crate::infra::write($value);)+ }};
}
pub fn check(a: u8, b: u8) {
    batch!(a);
    batch!(b);
}
