mod inventory;
mod limits;
mod manifest;
mod observations;
mod patches;

pub(crate) use inventory::workspace_inventory;
pub(crate) use limits::LimitsPolicy;
pub(crate) use manifest::ManifestPolicy;

use crate::selection::Selection;
use observations::Observations;
use std::path::Path;

pub(crate) fn inspect(
    root: &Path,
    selection: &Selection,
    host: &str,
    manifest: Option<&ManifestPolicy>,
    limits: Option<&LimitsPolicy>,
) -> Observations {
    let mut out = Observations::default();
    if let Some(policy) = manifest {
        manifest::check(root, selection, host, policy, &mut out);
    }
    if let Some(policy) = limits
        && policy.has_thresholds()
    {
        limits::check(root, policy, &mut out);
    }
    out
}
