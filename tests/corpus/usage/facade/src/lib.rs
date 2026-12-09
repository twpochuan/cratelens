pub use internal::reexported as public_alias;
pub use internal::through_module as public_module;

#[doc(hidden)]
pub fn external_api() {
    private_helper();
}

fn private_helper() {}

pub use internal::make_handle as from_facade;
