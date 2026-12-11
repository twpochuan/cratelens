#![cfg(feature = "active")]

#[test]
fn gated() {
    assert_eq!(macro_sites::present(), ());
}
