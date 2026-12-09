pub mod facade {
    pub use std::mem::drop as release;
    pub fn permit() {}
}
pub mod stage {
    pub use crate::facade::release;
}
pub mod consumer {
    pub fn qualified(s: String) {
        crate::stage::release(s);
    }
    pub fn renamed(s: String) {
        use crate::stage::release as dispose;
        dispose(s);
    }
    pub fn glob(s: String) {
        use crate::stage::*;
        release(s);
    }
    pub fn direct(s: String) {
        std::mem::drop(s);
    }
    pub fn explicit_core(s: String) {
        core::mem::drop(s);
    }
    pub fn local_core(value: usize) {
        use core::mem::drop;
        drop(value);
    }
    pub fn implicit_prelude(value: usize) {
        drop(value);
    }
    pub fn transitive() {
        crate::facade::permit();
    }
    pub fn uses() {
        let _ = store::provide();
        let _: Option<store::Handle> = None;
        let _f: fn() = store::raw::secret;
    }
}
pub mod factory {
    pub fn create() -> store::Record {
        store::Record { value: 1 }
    }
}
pub mod craft {
    pub fn literal() -> store::Record {
        store::Record { value: 1 }
    }
    pub fn update(s: store::Record) -> store::Record {
        store::Record { ..s }
    }
    pub fn return_constructor() -> fn(usize) -> store::Token {
        store::Token::Tuple
    }
    pub fn variants() {
        let _ = store::Token::Unit;
        let _ = store::Token::Tuple(1);
        let _ = store::Token::Named { value: 1 };
    }
}
pub mod platform {
    unsafe extern "C" {
        fn abs(x: i32) -> i32;
    }
    pub unsafe fn compute() -> i32 {
        unsafe { abs(-1) }
    }
}
pub mod surface {
    type Private = store::Handle;
    pub struct Envelope {
        private: Private,
        pub visible: Option<Private>,
    }
    pub enum Message {
        Empty,
        Payload(Private),
    }
    pub type Exposed = Private;
    #[doc(hidden)]
    pub struct HiddenType;
    impl HiddenType {
        pub fn hidden_method(_: Private) {}
    }
    pub mod aliases {
        pub use store::Handle as Exported;
        pub use store::Handle as Shadowed;
    }
    pub mod globs {
        pub use super::aliases::*;
        pub struct Shadowed;
    }
    #[doc(hidden)]
    pub type Hidden = Private;
    pub use store::Handle as PublicHandle;
    pub fn expose(value: Private) -> Option<Private> {
        Some(value)
    }
    pub trait Interface {
        type Result;
    }
    impl Interface for Envelope {
        type Result = Private;
    }
    impl Envelope {
        pub fn method(&self, _: Private) {}
    }
}
pub mod a {
    pub fn leaf() {}
    pub fn edge() {
        crate::b::leaf();
        crate::d::leaf();
    }
}
pub mod b {
    pub fn leaf() {
        crate::a::leaf();
    }
}
pub mod d {
    pub fn leaf() {
        crate::a::leaf();
    }
}
pub mod x {
    pub fn leaf() {}
    #[cfg(test)]
    pub fn edge() {
        crate::y::leaf();
    }
}
pub mod y {
    pub fn leaf() {}
    #[cfg(not(test))]
    pub fn edge() {
        crate::x::leaf();
    }
}
pub mod u {
    pub fn edge() {
        crate::v::edge();
    }
}
pub mod v {
    pub fn edge() {
        crate::w::edge();
    }
}
pub mod w {
    pub fn edge() {
        crate::u::edge();
    }
}
pub mod leaf {
    pub fn end() {}
}
pub mod dag {
    pub fn start() {
        crate::leaf::end();
    }
}
