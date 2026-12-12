macro_rules! ensure {
    ($ok:expr $(, $other:expr)?) => {{
        assert!($ok);
        $(assert!($other);)?
    }};
}
pub fn check(a: bool, b: bool) {
    ensure!(a);
    ensure!(b);
}
