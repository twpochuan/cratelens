use crate::{cargo_scan::selected_metadata, check::Selection, workspace_paths};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dependency {
    pub name: String,
    pub rename: Option<String>,
    #[serde(default = "normal")]
    pub kind: String,
    pub target: Option<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default = "enabled")]
    pub default_features: bool,
    #[serde(default)]
    pub features: BTreeSet<String>,
    pub requirement: String,
    pub source: Option<String>,
    pub registry: Option<String>,
    pub path: Option<String>,
}

fn enabled() -> bool {
    true
}
fn normal() -> String {
    "normal".into()
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub name: String,
    pub kind: BTreeSet<String>,
    pub crate_types: BTreeSet<String>,
    pub path: String,
    #[serde(default)]
    pub required_features: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Member {
    pub name: String,
    pub version: String,
    pub manifest: String,
    #[serde(default)]
    pub features: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub dependencies: BTreeSet<Dependency>,
    #[serde(default)]
    pub targets: BTreeSet<Target>,
}

#[derive(Deserialize)]
struct CargoDependency {
    name: String,
    rename: Option<String>,
    kind: Option<String>,
    target: Option<String>,
    optional: bool,
    uses_default_features: bool,
    features: BTreeSet<String>,
    req: String,
    source: Option<String>,
    registry: Option<String>,
    path: Option<PathBuf>,
}
#[derive(Deserialize)]
struct CargoTarget {
    name: String,
    kind: BTreeSet<String>,
    crate_types: BTreeSet<String>,
    src_path: PathBuf,
    #[serde(default, rename = "required-features")]
    required_features: BTreeSet<String>,
}
#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    id: String,
    manifest_path: PathBuf,
    dependencies: Vec<CargoDependency>,
    targets: Vec<CargoTarget>,
    features: BTreeMap<String, BTreeSet<String>>,
}
#[derive(Deserialize)]
struct Metadata {
    packages: Vec<CargoPackage>,
    workspace_members: BTreeSet<String>,
}

// Cargo emits absolute paths for path dependencies, including sibling packages outside the workspace.
pub(super) fn relative_path(root: &Path, path: &Path) -> Result<String, String> {
    if let Some(rel) = workspace_paths::relative(root, path) {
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
    workspace_paths::portable(&relative).ok_or_else(|| "invalid dependency path encoding".into())
}

pub(crate) fn workspace_inventory(
    root: &Path,
    selection: &Selection,
    host: &str,
) -> Result<Vec<Member>, String> {
    let metadata: Metadata = selected_metadata(root, selection, host, false)?;
    let mut members = Vec::new();
    for p in metadata
        .packages
        .into_iter()
        .filter(|p| metadata.workspace_members.contains(&p.id))
    {
        let mut targets = BTreeSet::new();
        for t in p.targets {
            targets.insert(Target {
                name: t.name,
                kind: t.kind,
                crate_types: t.crate_types,
                path: relative_path(root, &t.src_path)?,
                required_features: t.required_features,
            });
        }
        let mut dependencies = BTreeSet::new();
        for d in p.dependencies {
            let path = d
                .path
                .as_deref()
                .map(|p| relative_path(root, p))
                .transpose()?;
            dependencies.insert(Dependency {
                name: d.name,
                rename: d.rename,
                kind: d.kind.unwrap_or_else(normal),
                target: d.target,
                optional: d.optional,
                default_features: d.uses_default_features,
                features: d.features,
                requirement: d.req,
                source: d.source,
                registry: d.registry,
                path,
            });
        }
        members.push(Member {
            name: p.name,
            version: p.version,
            manifest: relative_path(root, &p.manifest_path)?,
            targets,
            dependencies,
            features: p.features,
        });
    }
    members.sort_by(|a, b| a.name.cmp(&b.name));
    if members.len() != metadata.workspace_members.len() {
        return Err("missing Cargo workspace member inventory".into());
    }
    Ok(members)
}
