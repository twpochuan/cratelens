pub fn unused() {}

pub fn cross_crate() {
    closure_helper();
}

fn closure_helper() {
    let start = || nested();
    start();
}

fn nested() {}

pub fn feature_only() {}

pub fn reexported() {}

pub mod through_module {
    pub struct Token;
    impl Token {
        pub fn external_method(&self) {}
    }
}

pub fn explicit_root() {
    root_helper();
}

fn root_helper() {}

#[test]
fn root_test() {
    test_helper();
}

#[cfg(test)]
fn test_helper() {}

#[unsafe(no_mangle)]
pub extern "C" fn exported_symbol() {
    exported_helper();
}

fn exported_helper() {}

pub fn rootless_a() {
    rootless_b();
}

fn rootless_b() {
    rootless_a();
}

pub mod handles {
    pub struct Handle;
    impl Handle {
        pub fn callable_on_return(&self) {}
    }
}

pub fn make_handle() -> handles::Handle {
    handles::Handle
}

pub struct Stable;
#[cfg(feature = "shape")]
impl Stable {
    pub fn earlier(&self) {}
}
impl Stable {
    pub fn shifted(&self) {}
}
