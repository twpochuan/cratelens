use crate::judge::matches as path_matches;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Scope {
    Crate,
    Module,
    Owner,
}

impl Copy for Scope {}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModulePolicy {
    pub allow_internal: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub owners: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub allow_external: BTreeMap<String, Vec<String>>,
}
pub(crate) type Modules = BTreeMap<String, ModulePolicy>;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    pub scope: Scope,
    pub layers: Vec<Vec<String>>,
    #[serde(default)]
    pub reason: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CycleRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    pub scope: Scope,
    #[serde(default)]
    pub reason: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GatewayRule {
    #[serde(default, deserialize_with = "explicit_id")]
    pub id: String,
    pub targets: Vec<String>,
    pub only_from: Vec<String>,
    #[serde(default)]
    pub reason: String,
}
#[derive(Clone, Debug, Deserialize)]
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
#[derive(Clone, Debug, Deserialize)]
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

#[derive(Clone, Debug, Default)]
pub(crate) struct BoundaryPolicy {
    pub modules: Modules,
    pub layers: Vec<LayerRule>,
    pub acyclic: Vec<CycleRule>,
    pub gateway: Vec<GatewayRule>,
    pub construct: Vec<ConstructRule>,
    pub public_api_forbid: Vec<PublicApiRule>,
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
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_alphanumeric() || unicode_ident::is_xid_continue(c))
}
fn named_path(s: &str) -> bool {
    s.split("::").all(identifier)
}
pub(crate) fn valid_pattern(s: &str) -> bool {
    s == "**" || named_path(s.strip_suffix("::**").unwrap_or(s))
}
// A local module's exact rustc path can include synthetic segments such as
// {closure#0}. Exact selectors are opaque; wildcards retain the usual Rust path grammar.
fn owner_selector(s: &str) -> bool {
    s.is_empty()
        || valid_pattern(s)
        || (!s.contains('*')
            && s.split("::")
                .all(|part| !part.is_empty() && !part.chars().any(char::is_control)))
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
pub(super) fn crate_name(path: &str) -> &str {
    path.split("::").next().unwrap_or(path)
}

pub(super) fn reaches(edges: &BTreeMap<String, Vec<String>>, start: &str, end: &str) -> bool {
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
                sorted(patterns, owner_selector)?;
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

    pub(crate) fn owner(&self, module: &str) -> Option<String> {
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

    pub(super) fn endpoint(&self, scope: Scope, module: &str) -> Option<String> {
        match scope {
            Scope::Crate => Some(crate_name(module).to_owned()),
            Scope::Module => Some(module.to_owned()),
            Scope::Owner => self.owner(module),
        }
    }
}
