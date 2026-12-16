mod bindings;
mod graph;
pub(crate) mod interface;
mod rules;

use crate::judge::{CountChecks, Reference, matches as path_matches};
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
    pub count_gaps: BTreeSet<String>,
    counts: CountChecks,
}

impl BoundaryResult {
    fn record(&mut self, r: &Reference, mut hit: Finding) {
        self.counts
            .hit(&mut hit, r.repeated_site, r.count_evidence.as_ref());
        self.findings.push(hit);
    }
}

fn allowed(patterns: &[String], r: &Reference) -> bool {
    patterns
        .iter()
        .any(|p| path_matches(p, &r.source_module) || path_matches(p, &r.source))
}

impl BoundaryPolicy {
    pub(crate) fn evaluate(&self, refs: &[Reference]) -> BoundaryResult {
        let mut result = BoundaryResult::default();
        let mut constructors = None;
        let workspace: BTreeSet<_> = refs
            .iter()
            .filter(|r| r.kind == "module")
            .map(|r| crate_name(&r.target))
            .collect();
        let has_owner_rule = self.layers.iter().any(|r| r.scope == Scope::Owner)
            || self.acyclic.iter().any(|r| r.scope == Scope::Owner);
        for r in refs {
            if r.kind == "definition" || r.is_export() {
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
                continue;
            }
            if r.kind == "construct" {
                for rule in &self.construct {
                    if rule.ty != r.target {
                        continue;
                    }
                    let route = r.impl_trait.as_ref().and_then(|factory| {
                        let access = match factory.indirect_method {
                            None => interface::Route::default(),
                            Some(method) => *constructors
                                .get_or_insert_with(|| interface::constructors(refs))
                                .get(&(r.unit.as_str(), method))?,
                        };
                        Some((&factory.path, access.uncertain))
                    });
                    if allowed(&rule.only_from, r) {
                        let Some(((name, uncertain), list)) =
                            route.zip(rule.allowed_traits.as_ref())
                        else {
                            continue;
                        };
                        if list.iter().any(|a| path_matches(a, name)) {
                            continue;
                        }
                        if uncertain {
                            result.count_gaps.insert(format!(
                                "driver_io_error: {}: cannot confirm the exposed implementation of {name} at {}:{}:{}. Expose a concrete factory and recheck",
                                rule.id, r.file, r.line, r.column
                            ));
                            continue;
                        }
                    }
                    let mut finding = r.hit(&rule.id, &rule.reason);
                    finding.allowed_from = rule.only_from.clone();
                    if let Some((name, false)) = route {
                        finding.via.push(name.clone());
                    }
                    result.record(r, finding);
                }
                continue;
            }
            for rule in &self.gateway {
                if !allowed(&rule.only_from, r)
                    && let Some(mut finding) = r.denied(&rule.targets, &rule.id, &rule.reason)
                {
                    finding.allowed_from = rule.only_from.clone();
                    result.record(r, finding);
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
                        result.record(r, r.hit(&rule.id, &rule.reason));
                    }
                }
            }
            self.module_direction(r, &workspace, &mut result);
        }
        for rule in &self.public_api_forbid {
            let roots = refs
                .iter()
                .filter(|r| r.kind == "module" && r.target == rule.krate)
                .map(|r| (r.target_unit.as_str(), r.target_index));
            let public = interface::exposed(refs.iter(), roots, rule.include_doc_hidden);
            for r in refs {
                if (r.kind == "api" || (rule.include_doc_hidden && r.kind == "api_hidden"))
                    && let Some(route) = public.get(&interface::owner(r))
                {
                    if r.unresolved_projection {
                        result.gaps.push(format!(
                            "driver_io_error: {}: cannot resolve the public associated type {} at {}:{}:{}. Spell out the concrete type and recheck",
                            rule.id, r.target, r.file, r.line, r.column
                        ));
                    }
                    let Some(mut hit) = r.denied(&rule.forbid_types, &rule.id, &rule.reason) else {
                        continue;
                    };
                    if route.uncertain {
                        result.count_gaps.insert(format!(
                            "driver_io_error: {}: cannot confirm the inherited implementation at {}:{}:{}. Expose a concrete type and recheck",
                            rule.id, r.file, r.line, r.column
                        ));
                        continue;
                    }
                    if r.uncertain_parameter {
                        result.count_gaps.insert(format!(
                                "driver_io_error: {}: cannot match expanded parameters at {}:{}:{} to the public signature. Spell out the parameters and recheck",
                                rule.id, r.file, r.line, r.column
                            ));
                    }
                    // Visibility selects builds, not a second exposure at the same position.
                    hit.kind = "api".into();
                    if let Some(entry) = route.entry {
                        let mut loc = entry.location();
                        loc.message = format!("Public entry through {}", entry.source);
                        hit.related.push(loc);
                    }
                    result.record(r, hit);
                }
            }
        }
        for rule in &self.acyclic {
            graph::cycles(
                self,
                rule,
                refs,
                &mut result.findings,
                &mut result.count_gaps,
            );
        }
        std::mem::take(&mut result.counts).finish(&mut result.count_gaps);
        result.findings = crate::judge::distinct(result.findings);
        result.gaps.sort();
        result.gaps.dedup();
        result
    }

    fn module_direction(
        &self,
        r: &Reference,
        workspace: &BTreeSet<&str>,
        out: &mut BoundaryResult,
    ) {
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
            out.record(
                r,
                r.hit(
                    &format!("modules.{krate}"),
                    "The destination owner lies outside the allowed dependency direction.",
                ),
            );
        }
    }
}
