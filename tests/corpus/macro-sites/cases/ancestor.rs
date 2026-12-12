pub mod infra {
    pub fn write() {}
}
macro_rules! emit {
    () => {
        crate::infra::write()
    };
}
macro_rules! empty {
    () => {};
}

#[cfg(not(test))]
#[attributes::unmark]
pub fn container() {
    #[test]
    fn retained() {
        empty!();
    }
    retained();
}
