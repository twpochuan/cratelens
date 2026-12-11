#![cfg_attr(not(feature = "active"), cfg(any()))]

#[test]
fn conditional() {
    assert_eq!(macro_sites::present(), ());
}
