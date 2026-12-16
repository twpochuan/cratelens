//! Private evidence tags shared by the driver and CLI.
//! Each copy has at most one value for a given (tag, path).
//! The CLI adds forwarded paths and resolved substitutions during scanning.

pub(crate) const EMITTED_CFG: u8 = 0;
pub(crate) const PROJECTION: u8 = 1;
pub(crate) const NESTED_EXPANSION: u8 = 2;
pub(crate) const PREDICATE: u8 = 4;
pub(crate) const NESTED_PREDICATE: u8 = 5;
pub(crate) const SIBLING_POSITION: u8 = 7;
pub(crate) const SELECTED_BRANCH: u8 = 8;
pub(crate) const ORDINARY_BRANCH: u8 = 9;
pub(crate) const BRANCH_PATH: u8 = 10;
