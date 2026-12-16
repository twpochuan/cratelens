use super::{
    inventory::{Member, relative_path, workspace_inventory},
    observations::Observations,
    patches,
};
use crate::{cargo_scan::selected_metadata, report::Severity, selection::Selection};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManifestPolicy {
    #[serde(default)]
    pub forbid_patches: bool,
    #[serde(default)]
    pub forbid_build_scripts: BTreeSet<String>,
    #[serde(default)]
    pub strict_direct_deps: bool,
    #[serde(default)]
    pub packages: Vec<Member>,
    #[serde(default)]
    pub resolved_sources: BTreeMap<String, String>,
}

impl ManifestPolicy {
    pub fn rule_ids(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.forbid_patches, "manifest.forbid_patches"),
            (
                !self.forbid_build_scripts.is_empty(),
                "manifest.forbid_build_scripts",
            ),
            (self.strict_direct_deps, "manifest.strict_direct_deps"),
            (
                !self.resolved_sources.is_empty(),
                "manifest.resolved_sources",
            ),
        ]
        .into_iter()
        .filter_map(|(enabled, id)| enabled.then_some(id))
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.strict_direct_deps && !self.packages.is_empty() {
            return Err("manifest.packages requires strict_direct_deps".into());
        }
        let mut names = BTreeSet::new();
        for p in &self.packages {
            if p.name.trim().is_empty() || !names.insert(&p.name) {
                return Err(format!("empty or duplicate manifest member {:?}", p.name));
            }
            if p.dependencies.iter().any(|d| {
                d.name.trim().is_empty() || !matches!(d.kind.as_str(), "normal" | "build" | "dev")
            }) {
                return Err(format!("invalid dependency inventory for {}", p.name));
            }
        }
        if self
            .resolved_sources
            .iter()
            .any(|(name, src)| name.trim().is_empty() || src.trim().is_empty())
        {
            return Err(
                "manifest.resolved_sources needs a package name and expected source".into(),
            );
        }
        Ok(())
    }
}

fn compare_set<T: Ord + Serialize>(
    label: &str,
    owner: &Member,
    expected: &BTreeSet<T>,
    actual: &BTreeSet<T>,
    out: &mut Observations,
) {
    for (change, mut difference) in [
        ("missing", expected.difference(actual)),
        ("unexpected", actual.difference(expected)),
    ] {
        for record in &mut difference {
            let identity = serde_json::to_string(record)
                .expect("inventory records use only serializable values");
            out.record(
                "manifest.strict_direct_deps",
                &owner.name,
                &format!("{label} {identity}"),
                &owner.manifest,
                format!("{change} {label} {identity}"),
                Severity::Error,
            );
        }
    }
}

fn compare_members(expected: &[Member], actual: &[Member], out: &mut Observations) {
    let index: BTreeMap<_, _> = actual.iter().map(|m| (m.name.as_str(), m)).collect();
    let names: BTreeSet<_> = expected.iter().map(|m| m.name.as_str()).collect();
    for m in actual.iter().filter(|m| !names.contains(m.name.as_str())) {
        out.record(
            "manifest.strict_direct_deps",
            "workspace",
            &m.name,
            &m.manifest,
            "unexpected workspace member".into(),
            Severity::Error,
        );
    }
    for e in expected {
        let Some(a) = index.get(e.name.as_str()) else {
            out.record(
                "manifest.strict_direct_deps",
                "workspace",
                &e.name,
                "Cargo.toml",
                "missing workspace member".into(),
                Severity::Error,
            );
            continue;
        };
        if a.version != e.version {
            out.record(
                "manifest.strict_direct_deps",
                &a.name,
                &a.version,
                &a.manifest,
                format!(
                    "expected package version {}, found {}",
                    e.version, a.version
                ),
                Severity::Error,
            );
        }
        if a.manifest != e.manifest {
            out.record(
                "manifest.strict_direct_deps",
                &a.name,
                &a.manifest,
                &a.manifest,
                format!("expected member manifest {}", e.manifest),
                Severity::Error,
            );
        }
        if a.features != e.features {
            out.record(
                "manifest.strict_direct_deps",
                &a.name,
                "package features",
                &a.manifest,
                format!(
                    "expected package features {:?}, found {:?}",
                    e.features, a.features
                ),
                Severity::Error,
            );
        }
        compare_set("target", a, &e.targets, &a.targets, out);
        compare_set("dependency", a, &e.dependencies, &a.dependencies, out);
    }
}

#[derive(Deserialize)]
struct Resolved {
    packages: Vec<Package>,
    resolve: Graph,
    workspace_members: BTreeSet<String>,
}
#[derive(Deserialize)]
struct Graph {
    nodes: Vec<Node>,
}
#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Edge>,
}
#[derive(Deserialize)]
struct Edge {
    pkg: String,
}
#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    source: Option<String>,
    manifest_path: PathBuf,
}

fn check_sources(
    root: &Path,
    selection: &Selection,
    host: &str,
    expected: &BTreeMap<String, String>,
    out: &mut Observations,
) -> Result<(), String> {
    let metadata: Resolved = selected_metadata(root, selection, host, true)?;
    let graph: BTreeMap<_, _> = metadata
        .resolve
        .nodes
        .into_iter()
        .map(|n| (n.id, n.deps))
        .collect();
    let mut pending: Vec<_> = metadata.workspace_members.into_iter().collect();
    let mut active = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !active.insert(id.clone()) {
            continue;
        }
        let deps = graph
            .get(&id)
            .ok_or_else(|| format!("missing resolved graph node {id}"))?;
        pending.extend(deps.iter().map(|d| d.pkg.clone()));
    }
    for p in metadata
        .packages
        .into_iter()
        .filter(|p| active.contains(&p.id))
    {
        let Some(requested) = expected.get(&p.name) else {
            continue;
        };
        let source = match p.source {
            Some(src) => src,
            None => format!(
                "path:{}",
                relative_path(
                    root,
                    p.manifest_path
                        .parent()
                        .ok_or("missing dependency directory")?
                )?
            ),
        };
        if source != *requested {
            out.record(
                "manifest.resolved_sources",
                "workspace",
                &p.name,
                "Cargo.toml",
                format!("resolved {source}, expected {requested}"),
                Severity::Error,
            );
        }
    }
    Ok(())
}

// The same resolver failure can also be reported by the workspace build.
fn metadata_gap(out: &mut Observations, error: String) {
    if error.starts_with("toolchain_mismatch: ") {
        out.gaps.push(error);
    } else {
        out.missing(error);
    }
}

pub(super) fn check(
    root: &Path,
    selection: &Selection,
    host: &str,
    policy: &ManifestPolicy,
    out: &mut Observations,
) {
    if policy.forbid_patches {
        patches::check(root, out);
    }
    if !policy.forbid_build_scripts.is_empty() || policy.strict_direct_deps {
        match workspace_inventory(root, selection, host) {
            Ok(actual) => {
                if policy.strict_direct_deps {
                    compare_members(&policy.packages, &actual, out);
                }
                for m in actual
                    .iter()
                    .filter(|m| policy.forbid_build_scripts.contains(&m.name))
                {
                    for t in m.targets.iter().filter(|t| t.kind.contains("custom-build")) {
                        out.record(
                            "manifest.forbid_build_scripts",
                            &m.name,
                            &t.path,
                            &m.manifest,
                            format!("custom-build target {} uses {}", t.name, t.path),
                            Severity::Error,
                        );
                    }
                }
            }
            Err(e) => metadata_gap(out, e),
        }
    }
    if !policy.resolved_sources.is_empty()
        && let Err(e) = check_sources(root, selection, host, &policy.resolved_sources, out)
    {
        metadata_gap(out, e);
    }
}
