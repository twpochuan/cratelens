use std::path::Path;
use std::process::Command;

pub(crate) fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let res = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| e.to_string())?;
    if !res.status.success() {
        return Err(format!(
            "enumerate tracked files: {}",
            String::from_utf8_lossy(&res.stderr).trim()
        ));
    }
    Ok(res.stdout)
}

pub(crate) fn checked_sha(root: &Path) -> Option<String> {
    let bytes = git(root, &["rev-parse", "--verify", "HEAD"]).ok()?;
    let sha = std::str::from_utf8(&bytes).ok()?.trim();
    (matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| sha.to_owned())
}

// Git's prefix is relative to the repository root, even for nested Cargo workspaces.
pub(crate) fn prefix(workspace: &Path) -> Option<String> {
    let output = git(workspace, &["rev-parse", "--show-prefix"]).ok()?;
    let raw = std::str::from_utf8(&output).ok()?.strip_suffix('\n')?;
    let prefix = raw.strip_suffix('\r').unwrap_or(raw).trim_end_matches('/');
    (prefix.is_empty() || crate::workspace_paths::policy_path(prefix)).then(|| prefix.to_owned())
}
