use crate::boundaries::{
    BoundaryPolicy, ConstructRule, CycleRule, GatewayRule, LayerRule, Modules, PublicApiRule,
};
use crate::judge::{self, Reference, Rule};
use crate::policy_checks::{LimitsPolicy, ManifestPolicy};
use crate::report::{Diagnostic, Finding, Severity};
use crate::waivers::{self, Waiver};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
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

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Coverage {
    #[serde(default)]
    pub required_files: BTreeSet<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Rules {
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

pub(crate) struct Policy {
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
    let file: PolicyFile = toml::from_str(&text).map_err(|e| format!("policy {display}: {e}"))?;
    if file.version != 1 {
        return Err(format!("unsupported policy version {}", file.version));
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
        ids,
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
        (skipped, exclusions)
    }

    pub fn health(&self, refs: &[Reference]) -> Vec<Finding> {
        let names: BTreeSet<_> = refs
            .iter()
            .filter(|r| matches!(r.kind.as_str(), "definition" | "module"))
            .map(|r| r.target.as_str())
            .collect();
        let crates: BTreeSet<_> = names
            .iter()
            .filter_map(|name| name.split("::").next())
            .collect();
        let mut out = Vec::new();
        let mut check = |id: &str, targets: &[String], universal: bool| {
            if universal {
                out.push(Finding {
                    rule: id.into(),
                    kind: "vacuous_rule".into(),
                    origin: "policy".into(),
                    reason: "The rule permits every candidate.".into(),
                    severity: Severity::Warning,
                    ..Default::default()
                });
            }
            for p in targets {
                if crates.contains(p.split("::").next().unwrap_or(""))
                    && !names.iter().any(|n| judge::matches(p, n))
                {
                    out.push(Finding {
                        rule: id.into(),
                        target: p.clone(),
                        kind: "rule_target_absent".into(),
                        origin: "policy".into(),
                        reason: "No matching definition in the selected workspace configuration."
                            .into(),
                        severity: Severity::Warning,
                        ..Default::default()
                    });
                }
            }
        };
        if let Some(m) = &self.manifest {
            check("manifest", &[], m.rule_ids().next().is_none());
        }
        for r in &self.forbid {
            check(&r.id, &r.to, false);
        }
        for r in &self.boundaries.gateway {
            check(&r.id, &r.targets, r.only_from.iter().any(|s| s == "**"));
        }
        for r in &self.boundaries.construct {
            check(
                &r.id,
                std::slice::from_ref(&r.ty),
                r.only_from.iter().any(|s| s == "**") && r.allowed_traits.is_none(),
            );
        }
        out
    }
}
