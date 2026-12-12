#[rustfmt::skip]
#[test]
fn tool_first() { assert!(true); }

#[cfg_attr(all(), rustfmt::skip)]
#[test]
fn conditional_tool() { assert!(true); }

#[test]
#[rustfmt::skip]
fn marker_first() { assert!(true); }

#[core::prelude::v1::test]
fn qualified() {
    assert!(true);
}

use core::prelude::v1::test as verify;
#[verify]
fn alias() {
    assert!(true);
}

mod private_glob {
    mod hidden {
        use attributes::test;
    }
    use hidden::*;
    #[test]
    fn stripped() {
        assert!(true);
    }
}

mod explicit_builtin {
    use attributes::*;
    use core::prelude::v1::test;
    #[test]
    fn stripped() {
        assert!(true);
    }
}
