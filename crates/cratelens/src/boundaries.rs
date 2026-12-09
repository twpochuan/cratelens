use crate::judge::{Reference, matches as path_matches};
use crate::report::{Finding, Location};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

mod bindings;
mod graph;
pub(crate) use bindings::link_bindings;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Scope {
    Crate,
    Module,
    Owner,
}

impl Copy for Scope {}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModulePolicy {
    pub allow_internal: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub owners: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub allow_external: BTreeMap<String, Vec<String>>,
}
pub(crate) type Modules = BTreeMap<String, ModulePolicy>;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    pub scope: Scope,
    pub layers: Vec<Vec<String>>,
    #[serde(default)]
    pub reason: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CycleRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    pub scope: Scope,
    #[serde(default)]
    pub reason: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GatewayRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    pub targets: Vec<String>,
    pub only_from: Vec<String>,
    #[serde(default)]
    pub reason: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConstructRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub only_from: Vec<String>,
    #[serde(default)]
    pub allowed_traits: Option<Vec<String>>,
    #[serde(default)]
    pub reason: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicApiRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    #[serde(rename = "crate")]
    pub krate: String,
    pub forbid_types: Vec<String>,
    pub include_doc_hidden: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Default)]
pub(crate) struct BoundaryPolicy {
    pub modules: Modules,
    pub layers: Vec<LayerRule>,
    pub acyclic: Vec<CycleRule>,
    pub gateway: Vec<GatewayRule>,
    pub construct: Vec<ConstructRule>,
    pub public_api_forbid: Vec<PublicApiRule>,
}

#[derive(Default)]
pub(crate) struct BoundaryResult {
    pub findings: Vec<Finding>,
    pub gaps: Vec<String>,
}

fn explicit_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    let id = String::deserialize(de)?;
    if id.trim().is_empty() {
        return Err(serde::de::Error::custom(
            "an explicit rule ID must be nonempty",
        ));
    }
    Ok(id)
}

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_')
}
fn named_path(s: &str) -> bool {
    s.split("::").all(identifier)
}
fn valid_pattern(s: &str) -> bool {
    s == "**" || named_path(s.strip_suffix("::**").unwrap_or(s))
}
fn sorted(values: &mut Vec<String>, check: fn(&str) -> bool) -> Result<(), String> {
    if let Some(value) = values.iter().find(|v| !check(v)) {
        return Err(format!("invalid policy selector {value:?}"));
    }
    values.sort();
    values.dedup();
    Ok(())
}
fn assign(id: &mut String, generated: String, ids: &mut BTreeSet<String>) -> Result<(), String> {
    if id.is_empty() {
        *id = generated;
    }
    if id.trim().is_empty() || !ids.insert(id.clone()) {
        return Err(format!("empty or duplicate rule id: {id:?}"));
    }
    Ok(())
}
fn owner_name(krate: &str, name: &str) -> String {
    if name.is_empty() {
        krate.to_owned()
    } else {
        format!("{krate}::{name}")
    }
}
fn crate_name(path: &str) -> &str {
    path.split("::").next().unwrap_or(path)
}
fn location(r: &Reference) -> Location {
    Location {
        file: r.file.clone(),
        line: r.line,
        column: r.column,
        message: String::new(),
    }
}
fn hit(id: &str, reason: &str, r: &Reference) -> Finding {
    Finding {
        rule: id.into(),
        source: r.source.clone(),
        target: r.target.clone(),
        kind: r.kind.clone(),
        via: r.via.clone(),
        origin: r.origin.clone(),
        reason: reason.into(),
        location: Some(location(r)),
        ..Finding::default()
    }
}
fn allowed(patterns: &[String], r: &Reference) -> bool {
    patterns
        .iter()
        .any(|p| path_matches(p, &r.source_module) || path_matches(p, &r.source))
}
fn target(patterns: &[String], r: &Reference) -> bool {
    patterns
        .iter()
        .any(|p| path_matches(p, &r.target) || r.via.iter().any(|v| path_matches(p, v)))
}
pub(crate) fn dependency_reference(r: &Reference) -> bool {
    !matches!(
        r.kind.as_str(),
        "construct" | "module" | "definition" | "api" | "api_hidden" | "unsafe" | "ffi"
    )
}
fn reaches(edges: &BTreeMap<String, Vec<String>>, start: &str, end: &str) -> bool {
    let mut seen = BTreeSet::new();
    let mut work = vec![start];
    while let Some(name) = work.pop() {
        if !seen.insert(name) {
            continue;
        }
        for child in edges.get(name).into_iter().flatten() {
            if child == end {
                return true;
            }
            work.push(child);
        }
    }
    false
}

impl BoundaryPolicy {
    pub(crate) fn validate(&mut self, ids: &mut BTreeSet<String>) -> Result<(), String> {
        for (krate, policy) in &mut self.modules {
            if !identifier(krate) {
                return Err(format!("invalid module crate {krate:?}"));
            }
            let id = format!("modules.{krate}");
            if !ids.insert(id.clone()) {
                return Err(format!("duplicate rule id {id}"));
            }
            for (name, edges) in &policy.allow_internal {
                if !name.is_empty() && !named_path(name) {
                    return Err(format!("invalid owner {name:?} in {krate}"));
                }
                for dest in edges {
                    if !policy.allow_internal.contains_key(dest) {
                        return Err(format!("undefined internal owner {dest:?} in {krate}"));
                    }
                }
                if reaches(&policy.allow_internal, name, name) {
                    return Err(format!(
                        "cyclic internal owner hierarchy in {krate} at {name:?}"
                    ));
                }
            }
            for (owner, patterns) in &mut policy.owners {
                if !policy.allow_internal.contains_key(owner) || patterns.is_empty() {
                    return Err(format!(
                        "unknown owner or empty owner patterns for {krate}::{owner}"
                    ));
                }
                sorted(patterns, |s| s.is_empty() || valid_pattern(s))?;
            }
            let mut scopes = Vec::<(&str, &str)>::new();
            for owner in policy.allow_internal.keys() {
                let patterns = policy.owners.get(owner).map_or_else(
                    || vec![owner.as_str()],
                    |v| v.iter().map(String::as_str).collect(),
                );
                for pattern in patterns {
                    for (other, prev) in &scopes {
                        if *other != owner
                            && (path_matches(prev, pattern.strip_suffix("::**").unwrap_or(pattern))
                                || path_matches(pattern, prev.strip_suffix("::**").unwrap_or(prev)))
                        {
                            return Err(format!(
                                "overlapping module owners {owner:?} and {other:?} in {krate}"
                            ));
                        }
                    }
                    scopes.push((owner, pattern));
                }
            }
            for (owner, targets) in &mut policy.allow_external {
                if !policy.allow_internal.contains_key(owner) {
                    return Err(format!(
                        "unknown external allowlist owner {owner:?} in {krate}"
                    ));
                }
                sorted(targets, named_path)?;
            }
        }
        for r in &mut self.layers {
            if r.layers.is_empty() || r.layers.iter().any(Vec::is_empty) {
                return Err("layers requires nonempty layer groups in low-to-high order".into());
            }
            let mut declared = BTreeSet::new();
            for layer in &mut r.layers {
                sorted(layer, valid_pattern)?;
                for pattern in layer {
                    if declared.iter().any(|prev: &String| {
                        path_matches(prev, pattern.strip_suffix("::**").unwrap_or(pattern))
                            || path_matches(pattern, prev.strip_suffix("::**").unwrap_or(prev))
                    }) {
                        return Err(format!("overlapping layers at {pattern:?}"));
                    }
                    declared.insert(pattern.clone());
                }
            }
            assign(
                &mut r.id,
                format!("layers({:?},{:?})", r.scope, r.layers),
                ids,
            )?;
        }
        for r in &mut self.acyclic {
            if r.scope == Scope::Crate {
                return Err("acyclic scope must be module or owner".into());
            }
            assign(&mut r.id, format!("acyclic({:?})", r.scope), ids)?;
        }
        for r in &mut self.gateway {
            if r.targets.is_empty() {
                return Err("gateway requires targets".into());
            }
            sorted(&mut r.targets, |p| {
                valid_pattern(p) || matches!(p, "@unsafe" | "@ffi")
            })?;
            sorted(&mut r.only_from, valid_pattern)?;
            assign(
                &mut r.id,
                format!("gateway({:?},{:?})", r.targets, r.only_from),
                ids,
            )?;
        }
        for r in &mut self.construct {
            if !named_path(&r.ty) {
                return Err(format!("invalid construction type {:?}", r.ty));
            }
            sorted(&mut r.only_from, valid_pattern)?;
            if let Some(traits) = &mut r.allowed_traits {
                sorted(traits, valid_pattern)?;
            }
            assign(
                &mut r.id,
                format!(
                    "construct({},{:?},{:?})",
                    r.ty, r.only_from, r.allowed_traits
                ),
                ids,
            )?;
        }
        for r in &mut self.public_api_forbid {
            if !identifier(&r.krate) || r.forbid_types.is_empty() {
                return Err("public_api_forbid requires a crate and forbidden types".into());
            }
            sorted(&mut r.forbid_types, valid_pattern)?;
            assign(
                &mut r.id,
                format!(
                    "public_api_forbid({},{:?},{})",
                    r.krate, r.forbid_types, r.include_doc_hidden
                ),
                ids,
            )?;
        }
        Ok(())
    }

    fn owner(&self, module: &str) -> Option<String> {
        let krate = crate_name(module);
        let policy = self.modules.get(krate)?;
        let relative = module.strip_prefix(krate)?.trim_start_matches("::");
        policy
            .allow_internal
            .keys()
            .find(|owner| {
                policy
                    .owners
                    .get(*owner)
                    .map_or(owner.as_str() == relative, |patterns| {
                        patterns.iter().any(|p| path_matches(p, relative))
                    })
            })
            .map(|owner| owner_name(krate, owner))
    }

    fn endpoint(&self, scope: Scope, module: &str) -> Option<String> {
        match scope {
            Scope::Crate => Some(crate_name(module).to_owned()),
            Scope::Module => Some(module.to_owned()),
            Scope::Owner => self.owner(module),
        }
    }

    pub(crate) fn evaluate(&self, refs: &[Reference]) -> BoundaryResult {
        let mut result = BoundaryResult::default();
        let workspace: BTreeSet<_> = refs
            .iter()
            .filter(|r| r.kind == "module")
            .map(|r| crate_name(&r.target))
            .collect();
        let has_owner_rule = self.layers.iter().any(|r| r.scope == Scope::Owner)
            || self.acyclic.iter().any(|r| r.scope == Scope::Owner);
        for r in refs {
            if r.kind == "definition" {
                continue;
            }
            if r.kind == "module" {
                if (self.modules.contains_key(crate_name(&r.target)) || has_owner_rule)
                    && self.owner(&r.target).is_none()
                {
                    result.gaps.push(format!(
                        "unowned_module: {} at {}:{}:{}",
                        r.target, r.file, r.line, r.column
                    ));
                }
                continue;
            }
            if matches!(r.kind.as_str(), "api" | "api_hidden") {
                for rule in &self.public_api_forbid {
                    if crate_name(&r.source_module) == rule.krate
                        && (r.kind == "api" || rule.include_doc_hidden)
                        && target(&rule.forbid_types, r)
                    {
                        result.findings.push(hit(&rule.id, &rule.reason, r));
                    }
                }
                continue;
            }
            if r.kind == "construct" {
                for rule in &self.construct {
                    if rule.ty == r.target
                        && (!allowed(&rule.only_from, r)
                            || r.impl_trait
                                .as_ref()
                                .zip(rule.allowed_traits.as_ref())
                                .is_some_and(|(t, list)| !list.iter().any(|a| path_matches(a, t))))
                    {
                        let mut finding = hit(&rule.id, &rule.reason, r);
                        finding.allowed_from = rule.only_from.clone();
                        if let Some(trait_path) = &r.impl_trait {
                            finding.via.push(trait_path.clone());
                        }
                        result.findings.push(finding);
                    }
                }
                continue;
            }
            for rule in &self.gateway {
                if target(&rule.targets, r) && !allowed(&rule.only_from, r) {
                    let mut finding = hit(&rule.id, &rule.reason, r);
                    finding.allowed_from = rule.only_from.clone();
                    result.findings.push(finding);
                }
            }
            if !dependency_reference(r) {
                continue;
            }
            for rule in &self.layers {
                if let (Some(source), Some(dest)) = (
                    self.endpoint(rule.scope, &r.source_module),
                    self.endpoint(rule.scope, &r.target_module),
                ) {
                    let tier = |value| {
                        rule.layers
                            .iter()
                            .position(|group| group.iter().any(|p| path_matches(p, value)))
                    };
                    if let (Some(a), Some(b)) = (tier(&source), tier(&dest))
                        && a < b
                    {
                        result.findings.push(hit(&rule.id, &rule.reason, r));
                    }
                }
            }
            self.module_direction(r, &workspace, &mut result.findings);
        }
        for rule in &self.acyclic {
            graph::cycles(self, rule, refs, &mut result.findings);
        }
        result.findings.sort();
        result.findings.dedup();
        result.gaps.sort();
        result.gaps.dedup();
        result
    }

    fn module_direction(&self, r: &Reference, workspace: &BTreeSet<&str>, out: &mut Vec<Finding>) {
        let krate = crate_name(&r.source_module);
        let Some(policy) = self.modules.get(krate) else {
            return;
        };
        let Some(source) = self.owner(&r.source_module) else {
            return;
        };
        let rel = |m: &str| {
            m.split_once("::")
                .map_or(String::new(), |(_, s)| s.to_owned())
        };
        let from = rel(&source);
        let permitted = if crate_name(&r.target_module) == krate {
            let Some(dest) = self.owner(&r.target_module) else {
                return;
            };
            source == dest || reaches(&policy.allow_internal, &from, &rel(&dest))
        } else if workspace.contains(crate_name(&r.target_module)) {
            let owner = self
                .owner(&r.target_module)
                .unwrap_or_else(|| r.target_module.clone());
            policy
                .allow_external
                .get(&from)
                .is_none_or(|targets| targets.contains(&owner))
        } else {
            true
        };
        if !permitted {
            out.push(hit(
                &format!("modules.{krate}"),
                "The destination owner lies outside the allowed dependency direction.",
                r,
            ));
        }
    }
}
