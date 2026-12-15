mod build;
mod cache;
mod diagnostic;
mod facts;
mod invocation;
mod metadata;
mod occurrences;
mod unit;
use crate::{launcher::Toolchain, selection::Selection};
use build::{build, clear_workspace_products, packages};
use facts::Scan;
use invocation::RunDir;
pub(crate) use invocation::{Error, validate_selection, workspace_root};
pub(crate) use metadata::selected_metadata;
use std::{fs, path::Path};

pub(crate) fn scan(root: &Path, selection: &Selection, tc: &Toolchain) -> Result<Scan, Error> {
    let packages = packages(root)?;
    let run = RunDir::create().map_err(|e| {
        Error::Incomplete(format!(
            "driver_io_error: create isolated analysis directory: {e}"
        ))
    })?;
    let facts_dir = run.0.join("facts");
    fs::create_dir(&facts_dir)
        .map_err(|e| Error::Incomplete(format!("driver_io_error: create facts directory: {e}")))?;
    // An imported macro can come from another member or an excluded path dependency.
    let sources: Vec<_> = packages
        .values()
        .flat_map(|p| &p.targets)
        .filter_map(|t| crate::workspace_paths::canonical(&t.src_path).ok())
        .collect();
    serde_json::to_vec(&sources)
        .map_err(std::io::Error::other)
        .and_then(|data| fs::write(run.0.join("members.json"), data))
        .map_err(|e| Error::Incomplete(format!("driver_io_error: write member sources: {e}")))?;
    let cache = cache::Cache::open(root, selection, tc);
    let mut build_dir = run.0.join("build");
    if let Some(c) = &cache
        && clear_workspace_products(root, &packages, selection, tc, &c.build, &run)
    {
        build_dir = c.build.clone();
    }
    let build = build(root, selection, tc, &run, &build_dir)?;
    Ok(facts::reconcile(
        build,
        &packages,
        &facts_dir,
        &build_dir,
        selection.target.as_deref().unwrap_or(&tc.host),
        tc,
        root,
    ))
}
