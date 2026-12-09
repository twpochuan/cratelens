use super::invocation::{RunDir, cargo, feature_args, missing_lock_message};
use crate::selection::Selection;
use serde::de::DeserializeOwned;
use std::path::Path;

pub(crate) fn selected_metadata<T: DeserializeOwned>(
    root: &Path,
    selection: &Selection,
    host: &str,
    resolve: bool,
) -> Result<T, String> {
    let command = || {
        let mut command = cargo();
        command
            .current_dir(root)
            .args(["metadata", "--format-version=1"]);
        command
            .arg("--filter-platform")
            .arg(selection.target.as_deref().unwrap_or(host));
        if !resolve {
            command.arg("--no-deps");
        }
        feature_args(&mut command, selection);
        command
    };
    let mut output = command()
        .arg("--locked")
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() && missing_lock_message(&String::from_utf8_lossy(&output.stderr)) {
        let temporary = RunDir::create().map_err(|e| e.to_string())?;
        output = command()
            .env(
                "CARGO_RESOLVER_LOCKFILE_PATH",
                temporary.0.join("Cargo.lock"),
            )
            .output()
            .map_err(|e| e.to_string())?;
    }
    if !output.status.success() {
        return Err(format!(
            "Cargo metadata: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| format!("invalid Cargo metadata: {e}"))
}
