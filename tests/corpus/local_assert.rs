macro_rules! ensure {
    ($ok:expr) => {
        assert!($ok);
    };
}

pub fn check(a: bool, b: bool) {
    ensure!(a);
    ensure!(b);
}
