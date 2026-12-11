pub fn present() {}

#[test]
fn bare() {
    assert_eq!(present(), ());
}

#[cfg_attr(all(), test)]
fn conditional_test() {
    assert_eq!(present(), ());
}

pub fn guard(valid: bool) {
    debug_assert!(valid);
}

#[cfg(feature = "shadow")]
#[macro_use(named)]
extern crate attributes;

#[cfg(feature = "shadow")]
#[named]
pub fn imported() {}

#[cfg(all(feature = "shadow", not(test)))]
pub mod shadow {
    use attributes::test;

    macro_rules! no_output {
        () => {};
    }

    #[test]
    pub fn retained() {
        no_output!();
    }

    #[test]
    pub fn rename_me() {
        no_output!();
    }

    mod nested {
        #[test]
        fn stripped() {
            assert_eq!(crate::present(), ());
        }
    }
}
