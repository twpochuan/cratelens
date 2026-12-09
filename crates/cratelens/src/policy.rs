mod health;

use crate::boundaries::{
    BoundaryPolicy, ConstructRule, CycleRule, GatewayRule, LayerRule, Modules, PublicApiRule,
};
use crate::judge::Rule;
use crate::policy_checks::{LimitsPolicy, ManifestPolicy};
use crate::report::Diagnostic;
use crate::selection::Selection;
use crate::waivers::{self, Waiver};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    #[serde(default)]
    scenarios: BTreeMap<String, Selection>,
    #[serde(default)]
    rules: Rules,
    #[serde(default)]
    modules: Modules,
    #[serde(default)]
    coverage: Coverage,
    manifest: Option<ManifestPolicy>,
    limits: Option<LimitsPolicy>,
    #[serde(default)]
    waivers: Vec<Waiver>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Coverage {
    #[serde(default)]
    pub required_files: BTreeSet<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Rules {
    unreferenced: Vec<crate::unreferenced::Rule>,
    forbid: Vec<Forbid>,
    layers: Vec<LayerRule>,
    acyclic: Vec<CycleRule>,
    gateway: Vec<GatewayRule>,
    construct: Vec<ConstructRule>,
    public_api_forbid: Vec<PublicApiRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forbid {
    id: Option<String>,
    from: String,
    to: Vec<String>,
    #[serde(default)]
    reason: String,
}

#[derive(Clone)]
pub(crate) struct Policy {
    pub unreferenced: Vec<crate::unreferenced::Rule>,
    pub scenarios: BTreeMap<String, Selection>,
    pub ids: BTreeSet<String>,
    pub forbid: Vec<Rule>,
    pub boundaries: BoundaryPolicy,
    pub manifest: Option<ManifestPolicy>,
    pub limits: Option<LimitsPolicy>,
    pub waivers: Vec<Waiver>,
    pub coverage: Coverage,
    pub text: String,
}

fn valid_pattern(pattern: &str) -> bool {
    let prefix = pattern.strip_suffix("::**").unwrap_or(pattern);
    pattern == "**"
        || prefix.split("::").all(|segment| {
            !segment.is_empty() && segment.chars().all(|c| c.is_alphanumeric() || c == '_')
        })
}

pub(crate) fn load(path: &Path, required: bool) -> Result<Option<Policy>, String> {
    let display = crate::workspace_paths::portable(path)
        .or_else(|| path.file_name()?.to_str().map(str::to_owned))
        .unwrap_or_else(|| "selected configuration".into());
    let text = match fs::read_to_string(path) {
        Err(e) if e.kind() == ErrorKind::NotFound && !required => return Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(format!("missing required policy {display}"));
        }
        other => other.map_err(|e| format!("read policy {display}: {e}"))?,
    };
    let mut file: PolicyFile =
        toml::from_str(&text).map_err(|e| format!("policy {display}: {e}"))?;
    if file.version != 1 {
        return Err(format!("unsupported policy version {}", file.version));
    }
    for (name, selection) in &mut file.scenarios {
        if name.trim().is_empty() || name.chars().any(char::is_control) || name.contains(";target=")
        {
            return Err(format!("invalid scenario name {name:?}"));
        }
        selection
            .normalize()
            .map_err(|error| format!("scenario {name}: {error}"))?;
    }
    for p in &file.coverage.required_files {
        if !crate::workspace_paths::policy_path(p) {
            return Err(format!("required file must be workspace-relative: {p}"));
        }
    }
    if let Some(m) = &file.manifest {
        m.validate()?;
    }
    if let Some(l) = &file.limits {
        l.validate()?;
    }
    waivers::validate(&file.waivers)?;
    let mut ids = BTreeSet::new();
    if let Some(m) = &file.manifest {
        ids.extend(m.rule_ids().map(str::to_owned));
        if m.rule_ids().next().is_none() {
            ids.insert("manifest".into());
        }
    }
    if file.limits.is_some() {
        ids.insert("limits.file_lines".into());
    }
    let mut forbid = Vec::new();
    for rule in file.rules.forbid {
        if rule.to.is_empty()
            || !valid_pattern(&rule.from)
            || !rule.to.iter().all(|p| valid_pattern(p))
        {
            return Err("forbid requires a source and at least one destination; use Rust paths, **, or a trailing ::**".into());
        }
        let mut targets = rule.to;
        targets.sort();
        targets.dedup();
        let id = rule
            .id
            .unwrap_or_else(|| format!("forbid({} -> {})", rule.from, targets.join(",")));
        if id.trim().is_empty() || !ids.insert(id.clone()) {
            return Err(format!("empty or duplicate rule id: {id:?}"));
        }
        forbid.push(Rule {
            id,
            from: rule.from,
            to: targets,
            reason: rule.reason,
        });
    }
    for rule in &mut file.rules.unreferenced {
        rule.validate(&mut ids)?;
    }
    let mut boundaries = BoundaryPolicy {
        modules: file.modules,
        layers: file.rules.layers,
        acyclic: file.rules.acyclic,
        gateway: file.rules.gateway,
        construct: file.rules.construct,
        public_api_forbid: file.rules.public_api_forbid,
    };
    boundaries.validate(&mut ids)?;
    Ok(Some(Policy {
        unreferenced: file.rules.unreferenced,
        ids,
        scenarios: file.scenarios,
        forbid,
        boundaries,
        manifest: file.manifest,
        limits: file.limits,
        coverage: file.coverage,
        waivers: file.waivers,
        text,
    }))
}

impl Policy {
    pub fn apply_target(
        &mut self,
        cfg: &BTreeSet<String>,
    ) -> (waivers::ExcludedTargets, Vec<Diagnostic>) {
        // An explicit std OS namespace has a known target-family restriction.
        let excluded = |p: &str| {
            let parts: Vec<_> = p.split("::").take(3).collect();
            match parts.as_slice() {
                ["std", "os", "windows"] => !cfg.contains("windows"),
                ["std", "os", "unix"] => !cfg.contains("unix"),
                _ => false,
            }
        };
        let mut skipped = waivers::ExcludedTargets::new();
        let mut exclusions = Vec::new();
        let mut keep = |id: &str, patterns: &mut Vec<String>| {
            patterns.retain(|p| {
                if excluded(p) {
                    skipped.entry(id.to_owned()).or_default().insert(p.clone());
                    exclusions.push(Diagnostic {
                        code: "not-applicable-on-host".into(),
                        detail: format!("{id}: {p} is outside the selected target family"),
                    });
                    false
                } else {
                    true
                }
            });
            if patterns.is_empty() {
                skipped
                    .entry(id.to_owned())
                    .or_default()
                    .insert("**".into());
                false
            } else {
                true
            }
        };
        self.forbid.retain_mut(|r| keep(&r.id, &mut r.to));
        self.boundaries
            .gateway
            .retain_mut(|r| keep(&r.id, &mut r.targets));
        self.boundaries
            .public_api_forbid
            .retain_mut(|r| keep(&r.id, &mut r.forbid_types));
        self.boundaries.construct.retain(|r| {
            if excluded(&r.ty) {
                let mut targets = vec![r.ty.clone()];
                keep(&r.id, &mut targets)
            } else {
                true
            }
        });
        (skipped, exclusions)
    }
}
