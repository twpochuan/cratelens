#[cfg(not(test))]
mod prod {
    use attributes::test;

    macro_rules! empty {
        () => {};
    }

    #[test]
    fn sample() {
        mod nested {
            fn retained() {
                empty!();
            }
        }
    }
}
