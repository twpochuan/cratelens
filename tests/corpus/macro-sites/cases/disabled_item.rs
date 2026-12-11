#![deny(unexpected_cfgs)]

#[cfg(any())]
#[cfg_attr(legacy_platform, allow(unused))]
fn stripped() {}

#[cfg_attr(all(), cfg(any()), cfg_attr(legacy_platform, allow(unused)))]
fn stripped_by_nested_configuration() {}

#[allow(unexpected_cfgs)]
pub mod inner {
    #[cfg_attr(legacy_platform, allow(unused))]
    pub fn kept() {}
}
