use super::Policy;
use crate::boundaries::Scope;
use crate::judge::{Reference, matches};
use crate::report::{Finding, Severity};
use std::collections::BTreeSet;

struct Inventory<'a> {
    crates: BTreeSet<&'a str>,
    modules: BTreeSet<&'a str>,
    symbols: BTreeSet<&'a str>,
    owners: BTreeSet<String>,
}

impl<'a> Inventory<'a> {
    fn new(policy: &Policy, refs: &'a [Reference]) -> Self {
        let modules: BTreeSet<_> = refs
            .iter()
            .filter(|r| r.kind == "module")
            .map(|r| r.target.as_str())
            .collect();
        let crates = modules
            .iter()
            .filter_map(|m| m.split("::").next())
            .collect();
        // Facade bindings and re-exports can be policy targets alongside nominal definitions.
        let mut symbols = BTreeSet::new();
        for r in refs {
            symbols.extend([r.target.as_str(), r.source.as_str()]);
            symbols.extend(r.via.iter().map(String::as_str));
        }
        let owners = modules
            .iter()
            .filter_map(|m| policy.boundaries.owner(m))
            .collect();
        Self {
            crates,
            modules,
            symbols,
            owners,
        }
    }

    fn internal(&self, pattern: &str) -> bool {
        self.crates
            .contains(pattern.split("::").next().unwrap_or(""))
    }
}

fn warning(id: &str, kind: &str, target: &str, reason: &str) -> Finding {
    Finding {
        rule: id.into(),
        kind: kind.into(),
        target: target.into(),
        origin: "policy".into(),
        reason: reason.into(),
        severity: Severity::Warning,
        ..Finding::default()
    }
}

#[derive(Default)]
struct Health {
    warnings: BTreeSet<Finding>,
}

impl Health {
    fn check<'a>(&mut self, id: &str, pattern: &str, names: impl IntoIterator<Item = &'a str>) {
        if !names.into_iter().any(|name| matches(pattern, name)) {
            self.warnings.insert(warning(
                id,
                "rule_target_absent",
                pattern,
                "No matching target in the selected workspace configuration.",
            ));
        }
    }

    fn vacuous(&mut self, id: &str) {
        self.warnings.insert(warning(
            id,
            "vacuous_rule",
            "",
            "The rule permits every candidate.",
        ));
    }
}

impl Policy {
    pub(crate) fn health(&self, refs: &[Reference], unmatched_limits: &[String]) -> Vec<Finding> {
        let inventory = Inventory::new(self, refs);
        let mut health = Health::default();
        let universal = |patterns: &[String]| patterns.iter().any(|p| p == "**");
        let symbol = |health: &mut Health, id: &str, selector: &str, workspace_only: bool| {
            // The compiler inventory enumerates workspace definitions, not every external item.
            if !selector.starts_with('@') && (workspace_only || inventory.internal(selector)) {
                health.check(id, selector, inventory.symbols.iter().copied());
            }
        };
        if self
            .manifest
            .as_ref()
            .is_some_and(|m| m.rule_ids().next().is_none())
        {
            health.vacuous("manifest");
        }
        if self
            .limits
            .as_ref()
            .is_some_and(|limits| !limits.has_thresholds())
        {
            health.vacuous("limits.file_lines");
        }
        for path in unmatched_limits {
            health.warnings.insert(warning(
                "limits.file_lines",
                "rule_target_absent",
                path,
                "No tracked file matches this limit. Check the pattern from the Git root.",
            ));
        }
        for r in &self.unreferenced {
            symbol(&mut health, &r.id, &r.from, true);
        }
        for r in &self.forbid {
            symbol(&mut health, &r.id, &r.from, true);
            for p in &r.to {
                symbol(&mut health, &r.id, p, false);
            }
        }
        for r in &self.boundaries.gateway {
            if universal(&r.only_from) {
                health.vacuous(&r.id);
            }
            for p in &r.targets {
                symbol(&mut health, &r.id, p, false);
            }
            for p in &r.only_from {
                symbol(&mut health, &r.id, p, true);
            }
        }
        for r in &self.boundaries.construct {
            if universal(&r.only_from) && r.allowed_traits.as_deref().is_none_or(universal) {
                health.vacuous(&r.id);
            }
            symbol(&mut health, &r.id, &r.ty, false);
            for p in &r.only_from {
                symbol(&mut health, &r.id, p, true);
            }
            for p in r.allowed_traits.iter().flatten() {
                symbol(&mut health, &r.id, p, false);
            }
        }
        for r in &self.boundaries.public_api_forbid {
            health.check(&r.id, &r.krate, inventory.crates.iter().copied());
            for p in &r.forbid_types {
                symbol(&mut health, &r.id, p, false);
            }
        }
        for r in &self.boundaries.layers {
            if r.layers.len() == 1 {
                health.vacuous(&r.id);
            }
            for p in r.layers.iter().flatten() {
                match r.scope {
                    Scope::Owner => {
                        health.check(&r.id, p, inventory.owners.iter().map(String::as_str))
                    }
                    Scope::Module if inventory.internal(p) => {
                        health.check(&r.id, p, inventory.modules.iter().copied())
                    }
                    _ => (),
                }
            }
        }
        for (krate, config) in &self.boundaries.modules {
            let id = format!("modules.{krate}");
            health.check(&id, krate, inventory.crates.iter().copied());
            for owner in config.allow_internal.keys() {
                let implicit = [owner.clone()];
                let selectors = config
                    .owners
                    .get(owner)
                    .map_or(implicit.as_slice(), Vec::as_slice);
                for selector in selectors {
                    let pattern = if selector.is_empty() {
                        krate.clone()
                    } else {
                        format!("{krate}::{selector}")
                    };
                    health.check(&id, &pattern, inventory.modules.iter().copied());
                }
            }
        }
        health.warnings.into_iter().collect()
    }
}
