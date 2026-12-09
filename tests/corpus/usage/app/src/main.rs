fn main() {
    internal::cross_crate();
    #[cfg(feature = "extra")]
    {
        internal::feature_only();
        internal::Stable.earlier();
        internal::Stable.shifted();
    }
}
