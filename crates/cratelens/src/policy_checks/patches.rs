use super::observations::Observations;
use crate::{report::Severity, workspace_paths};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs, io,
    path::{Path, PathBuf},
};

fn read(path: &Path) -> Result<toml::Table, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("read {}: {e}", path.display()))
}

fn configuration(dir: &Path) -> Option<PathBuf> {
    // Cargo prefers the extensionless file when both names exist.
    ["config", "config.toml"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|p| p.exists())
}

fn cargo_home() -> Option<PathBuf> {
    env::var_os("CARGO_HOME").map(PathBuf::from).or_else(|| {
        env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(|p| PathBuf::from(p).join(".cargo"))
    })
}

fn load_patches(
    path: &Path,
    table: &toml::Table,
    found: &mut BTreeMap<(String, String), PathBuf>,
) -> Result<(), String> {
    let Some(patches) = table.get("patch") else {
        return Ok(());
    };
    for (registry, entries) in patches.as_table().ok_or("invalid Cargo patch table")? {
        for name in entries
            .as_table()
            .ok_or("invalid Cargo patch registry")?
            .keys()
        {
            found.insert((registry.clone(), name.clone()), path.to_owned());
        }
    }
    Ok(())
}

fn load_config(
    path: &Path,
    stack: &mut BTreeSet<PathBuf>,
    found: &mut BTreeMap<(String, String), PathBuf>,
) -> Result<(), String> {
    let location = workspace_paths::canonical(path)
        .map_err(|e| format!("read Cargo config {}: {e}", path.display()))?;
    if !stack.insert(location.clone()) {
        return Err(format!("cyclic Cargo config include at {}", path.display()));
    }
    let table = read(path)?;
    if let Some(includes) = table.get("include") {
        let entries: Vec<_> = match includes.as_array() {
            Some(a) => a.iter().collect(),
            None => vec![includes],
        };
        for inc in entries {
            let name = inc
                .as_str()
                .or_else(|| inc.get("path").and_then(toml::Value::as_str))
                .ok_or("invalid Cargo include")?;
            let file = path.parent().ok_or("invalid Cargo config path")?.join(name);
            let optional = inc
                .get("optional")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            if optional && fs::metadata(&file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                continue;
            }
            load_config(&file, stack, found)?;
        }
    }
    load_patches(path, &table, found)?;
    stack.remove(&location);
    Ok(())
}

pub(super) fn check(root: &Path, out: &mut Observations) {
    let manifest = root.join("Cargo.toml");
    let mut found = BTreeMap::new();
    if let Err(e) = read(&manifest).and_then(|m| load_patches(&manifest, &m, &mut found)) {
        out.missing(e);
    }
    let mut configs: Vec<_> = root
        .ancestors()
        .filter_map(|p| configuration(&p.join(".cargo")))
        .collect();
    configs.reverse();
    if let Some(home) = cargo_home().and_then(|h| configuration(&h))
        && !configs.contains(&home)
    {
        configs.insert(0, home);
    }
    for file in configs {
        if let Err(e) = load_config(&file, &mut BTreeSet::new(), &mut found) {
            out.missing(e);
        }
    }
    for ((registry, name), file) in found {
        let local = workspace_paths::relative(root, &file);
        let display = local.as_deref().unwrap_or("external Cargo configuration");
        out.record(
            "manifest.forbid_patches",
            "workspace",
            &format!("{registry}/{name}"),
            display,
            format!("effective patch for {name} in {registry}"),
            Severity::Error,
        );
        if local.is_none()
            && let Some(f) = out.findings.last_mut()
        {
            f.location = None;
        }
    }
}
