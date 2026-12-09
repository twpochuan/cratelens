use std::path::{Component, Path, PathBuf};

pub(crate) fn portable(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for part in path.components() {
        match part {
            Component::Normal(value) => parts.push(value.to_str()?),
            Component::ParentDir => parts.push(".."),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

pub(crate) fn relative(root: &Path, path: &Path) -> Option<String> {
    let absolute = path.canonicalize().ok()?;
    portable(absolute.strip_prefix(root.canonicalize().ok()?).ok()?)
}

// Cargo emits absolute paths for path dependencies, including sibling packages outside the workspace.
pub(crate) fn relative_to_workspace(root: &Path, path: &Path) -> Result<String, String> {
    if let Some(rel) = relative(root, path) {
        return Ok(if rel.is_empty() { ".".into() } else { rel });
    }
    let base = root.canonicalize().map_err(|e| e.to_string())?;
    let path = path.canonicalize().map_err(|e| e.to_string())?;
    let a: Vec<_> = base.components().collect();
    let b: Vec<_> = path.components().collect();
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    if common == 0
        || a[common..]
            .iter()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("dependency is on a different filesystem root".into());
    }
    let mut relative = PathBuf::new();
    for _ in &a[common..] {
        relative.push("..");
    }
    for c in &b[common..] {
        relative.push(c.as_os_str());
    }
    portable(&relative).ok_or_else(|| "invalid dependency path encoding".into())
}

pub(crate) fn policy_path(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('\\')
        && !s.as_bytes().get(1).is_some_and(|b| *b == b':')
        && s.split('/').all(|c| !matches!(c, "" | "." | ".."))
        && Path::new(s)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

pub(crate) fn reported(s: &str) -> Option<String> {
    let posix = if cfg!(windows) {
        s.replace('\\', "/")
    } else {
        s.to_owned()
    };
    policy_path(&posix).then_some(posix)
}

// Git's prefix is relative to the repository root, even for nested Cargo workspaces.
pub(crate) fn repository_prefix(workspace: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .current_dir(workspace)
        .args(["rev-parse", "--show-prefix"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = std::str::from_utf8(&output.stdout)
        .ok()?
        .strip_suffix('\n')?;
    let prefix = raw.strip_suffix('\r').unwrap_or(raw).trim_end_matches('/');
    (prefix.is_empty() || policy_path(prefix)).then(|| prefix.to_owned())
}
