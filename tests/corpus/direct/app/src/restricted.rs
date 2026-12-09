use store::Item as Local;
pub use store::Item as Public;
pub const COPIED: u8 = store::LIMIT;
pub static SNAPSHOT: u8 = store::CURRENT;
pub type Handle = store::Item;
pub struct Entry {
    pub field: store::Item,
}
pub fn load(_: Local) -> Option<Public> {
    let _as_value: fn() = store::open;
    crate::facade::acquire();
    None
}
