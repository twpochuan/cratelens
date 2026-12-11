#![cfg(not(test))]

macro_rules! empty {
    () => {};
}

#[cfg_attr(all(), attributes::keep)]
#[test]
pub fn retained() {
    empty!();
}

#[inline]
#[test]
#[attributes::keep]
fn stripped() {
    empty!();
}
