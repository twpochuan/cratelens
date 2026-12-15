mod bindings;
mod graph;
mod rules;

use crate::judge::{Reference, matches as path_matches};
use crate::report::Finding;
pub(crate) use bindings::link_bindings;
pub(crate) use rules::{
    BoundaryPolicy, ConstructRule, CycleRule, GatewayRule, LayerRule, Modules, PublicApiRule,
    Scope, valid_pattern,
};
use rules::{crate_name, reaches};
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct BoundaryResult {
    pub findings: Vec<Finding>,
    pub gaps: Vec<String>,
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
        location: Some(r.location()),
        occurrence: r.occurrence,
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

impl BoundaryPolicy {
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
            if matches!(r.kind.as_str(), "definition" | "usage_export") {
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
            if !r.is_dependency() {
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
        result.findings = crate::judge::distinct(result.findings);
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
