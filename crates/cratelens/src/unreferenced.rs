use crate::boundaries::valid_pattern;
use crate::judge::{Reference, matches};
use crate::report::{Finding, Location, Severity};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    #[default]
    Warning,
    Error,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Rule {
    pub id: String,
    pub from: String,
    pub roots: Vec<String>,
    pub include_tests: bool,
    severity: Level,
    reason: String,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            id: "unreferenced".into(),
            from: "**".into(),
            roots: vec![],
            include_tests: true,
            severity: Level::Warning,
            reason: String::new(),
        }
    }
}

impl Rule {
    pub fn validate(&mut self, ids: &mut BTreeSet<String>) -> Result<(), String> {
        if self.id.trim().is_empty() || !ids.insert(self.id.clone()) {
            return Err(format!("empty or duplicate rule id: {:?}", self.id));
        }
        if !valid_pattern(&self.from) || !self.roots.iter().all(|p| valid_pattern(p)) {
            return Err(
                "invalid unreferenced selector; use a Rust path, ** or a trailing ::**".into(),
            );
        }
        self.roots.sort();
        self.roots.dedup();
        Ok(())
    }
}

// Unit IDs distinguish crate targets and applied configurations during graph traversal.
// The source identity below reconciles the same declaration across those compilations.
type Node<'a> = (&'a str, &'a str);
type Graph<'a> = BTreeMap<Node<'a>, BTreeSet<Node<'a>>>;

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct ItemKey {
    name: String,
    location: Location,
}

#[derive(Default)]
pub(crate) struct Observation {
    pub roots: BTreeMap<String, BTreeSet<String>>,
    pub reached: BTreeSet<ItemKey>,
    candidates: BTreeMap<ItemKey, String>,
}

fn visit<'a>(graph: &Graph<'a>, mut pending: Vec<Node<'a>>) -> BTreeSet<Node<'a>> {
    let mut reached = BTreeSet::new();
    while let Some(node) = pending.pop() {
        if reached.insert(node)
            && let Some(next) = graph.get(&node)
        {
            pending.extend(next.iter().copied());
        }
    }
    reached
}

fn selects(selector: &str, definition: &Reference) -> bool {
    matches(selector, &definition.target)
        || definition.via.iter().any(|name| matches(selector, name))
}

pub(crate) fn observe(rule: &Rule, refs: &[Reference]) -> Observation {
    let mut graph = Graph::new();
    let mut exposed = Graph::new();
    let mut entries = BTreeMap::<Node<'_>, BTreeSet<String>>::new();
    let mut public_surface = Vec::new();
    let mut declarations = Vec::new();
    let selected = refs.iter().filter(|r| rule.include_tests || !r.test_unit);
    let workspace_units: BTreeSet<_> = selected.clone().map(|r| r.unit.as_str()).collect();
    for r in selected {
        let target = (r.target_unit.as_str(), r.target.as_str());
        let source = (r.unit.as_str(), r.source.as_str());
        if let Some(d) = &r.usage {
            declarations.push((target, r, d.candidate));
            for reason in &d.roots {
                if (reason != "publishable-api" || r.publishable_api)
                    && (reason != "test" || rule.include_tests)
                {
                    entries.entry(target).or_default().insert(reason.clone());
                }
            }
            for selector in &rule.roots {
                if selects(selector, r) {
                    entries
                        .entry(target)
                        .or_default()
                        .insert(format!("explicit: {selector}"));
                }
            }
            if let Some((unit, name)) = &d.owner_type {
                graph.entry(target).or_default().insert((unit, name));
            }
            if let Some(method) = &d.derived_in {
                graph.entry((target.0, method)).or_default().insert(target);
            }
            if let Some(name) = &d.exposed_by {
                exposed.entry((target.0, name)).or_default().insert(target);
            }
            if let Some((unit, name)) = &d.trait_member {
                let member = (unit.as_str(), name.as_str());
                graph.entry(target).or_default().insert(member);
                if member.0 == target.0 {
                    // A trait declared in the implementation's crate can dispatch locally.
                    graph.entry(member).or_default().insert(target);
                } else if let Some((unit, name)) = &d.owner_type
                    && workspace_units.contains(unit.as_str())
                {
                    // A reachable receiver can be passed to an external trait, even implicitly.
                    graph.entry((unit, name)).or_default().insert(target);
                } else {
                    entries
                        .entry(target)
                        .or_default()
                        .insert("potential-external-trait-dispatch".into());
                }
            }
        } else if r.kind == "usage_export" {
            exposed
                .entry((source.0, r.source_module.as_str()))
                .or_default()
                .insert(target);
            if r.publishable_api {
                public_surface.push((target, "public-reexport"));
                entries
                    .entry(target)
                    .or_default()
                    .insert(format!("public-reexport: {}", r.source));
            }
        } else if matches!(r.kind.as_str(), "api" | "api_hidden") {
            let owner = (source.0, r.api_owner.as_deref().unwrap_or(source.1));
            exposed.entry(owner).or_default().insert(target);
            if r.publishable_api {
                public_surface.push((target, "public-signature"));
            }
        } else if (r.is_dependency() && !matches!(r.kind.as_str(), "import" | "reexport"))
            || r.kind == "construct"
        {
            graph.entry(source).or_default().insert(target);
        }
    }
    for reason in ["public-reexport", "public-signature"] {
        let seeds = public_surface
            .iter()
            .filter(|(_, kind)| *kind == reason)
            .map(|(node, _)| *node)
            .collect();
        for node in visit(&exposed, seeds) {
            entries.entry(node).or_default().insert(reason.into());
        }
    }
    let reached = visit(&graph, entries.keys().copied().collect());
    let mut result = Observation::default();
    for ((_, symbol), reasons) in entries {
        result
            .roots
            .entry(symbol.into())
            .or_default()
            .extend(reasons);
    }
    for (node, reference, candidate) in declarations {
        if candidate {
            let key = ItemKey {
                // rustc renumbers anonymous impl owners when cfg removes an earlier impl.
                // Equal names expanded at the same call site conservatively share usage.
                name: node.1.rsplit("::").next().unwrap_or(node.1).into(),
                location: reference.location(),
            };
            if reached.contains(&node) {
                result.reached.insert(key.clone());
            }
            if selects(&rule.from, reference) {
                result.candidates.insert(key, node.1.into());
            }
        }
    }
    result
}

impl Observation {
    pub fn findings(&self, rule: &Rule, reached: &BTreeSet<ItemKey>) -> Vec<Finding> {
        self.candidates
            .iter()
            .filter(|(key, _)| !reached.contains(key))
            .map(|(item, symbol)| Finding {
                rule: rule.id.clone(),
                kind: "unreferenced".into(),
                source: symbol.clone(),
                target: symbol.clone(),
                origin: "source".into(),
                reason: if rule.reason.is_empty() {
                    "No observed path from a usage root in the required scenarios.".into()
                } else {
                    rule.reason.clone()
                },
                severity: match rule.severity {
                    Level::Warning => Severity::Warning,
                    Level::Error => Severity::Error,
                },
                location: Some(item.location.clone()),
                ..Default::default()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::Declaration;

    fn declaration(unit: &str, symbol: &str, entry: bool) -> Reference {
        Reference {
            kind: "definition".into(),
            unit: unit.into(),
            target_unit: unit.into(),
            target: symbol.into(),
            source: symbol.into(),
            usage: Some(Declaration {
                candidate: true,
                roots: if entry { vec!["entry".into()] } else { vec![] },
                ..Default::default()
            }),
            file: "src/lib.rs".into(),
            line: 2,
            column: 1,
            ..Default::default()
        }
    }

    fn call(unit: &str, source: &str, target_unit: &str, target: &str) -> Reference {
        Reference {
            kind: "call".into(),
            unit: unit.into(),
            source: source.into(),
            target_unit: target_unit.into(),
            target: target.into(),
            ..Default::default()
        }
    }

    #[test]
    fn foreign_dispatch_depends_on_the_reachable_workspace_receiver() {
        let rule = Rule::default();
        let mut refs = vec![
            declaration("app", "app::main", true),
            declaration("domain", "domain::Live", false),
            declaration("domain", "domain::Dead", false),
            declaration("contracts", "contracts::Trait::dispatch", false),
            call("app", "app::main", "domain", "domain::Live"),
        ];
        for (method, owner) in [
            ("app::live_impl", Some(("domain", "domain::Live"))),
            ("app::dead_impl", Some(("domain", "domain::Dead"))),
            ("app::foreign_impl", Some(("std", "std::Foreign"))),
            ("app::non_adt_impl", None),
        ] {
            let mut implementation = declaration("app", method, false);
            let d = implementation.usage.as_mut().unwrap();
            d.owner_type = owner.map(|(u, n)| (u.into(), n.into()));
            d.trait_member = Some(("contracts".into(), "contracts::Trait::dispatch".into()));
            refs.push(implementation);
        }
        let observed = observe(&rule, &refs);
        let dead: BTreeSet<_> = observed
            .findings(&rule, &observed.reached)
            .into_iter()
            .map(|f| f.target)
            .collect();
        assert_eq!(
            dead,
            BTreeSet::from(["app::dead_impl".into(), "domain::Dead".into()])
        );
        for method in ["app::foreign_impl", "app::non_adt_impl"] {
            assert!(observed.roots[method].contains("potential-external-trait-dispatch"));
        }
        assert!(!observed.roots.contains_key("app::live_impl"));
    }

    #[test]
    fn test_units_contribute_neither_candidates_nor_edges_when_excluded() {
        let mut test = declaration("tests", "tests::case", false);
        test.usage.as_mut().unwrap().roots.push("test".into());
        test.test_unit = true;
        let mut test_call = call("tests", "tests::case", "app", "app::used_by_test");
        test_call.test_unit = true;
        let refs = [
            declaration("app", "app::used_by_test", false),
            test,
            test_call,
        ];
        let rule: Rule = toml::from_str("").unwrap();
        let with_tests = observe(&rule, &refs);
        assert!(with_tests.findings(&rule, &with_tests.reached).is_empty());
        let rule: Rule = toml::from_str("include_tests = false").unwrap();
        let production = observe(&rule, &refs);
        let findings = production.findings(&rule, &production.reached);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].target, "app::used_by_test");
        assert!(production.roots.is_empty());
    }

    #[test]
    fn uses_only_paths_present_together_in_a_compilation() {
        let rule = Rule {
            from: "domain::unused".into(),
            ..Default::default()
        };
        let observations = [("debug", true), ("optimized", false)].map(|(unit, first)| {
            let mut refs = vec![
                declaration(unit, "app::main", true),
                declaration(unit, "domain::bridge", false),
                declaration(unit, "domain::unused", false),
            ];
            refs.push(if first {
                call(unit, "app::main", unit, "domain::bridge")
            } else {
                call(unit, "domain::bridge", unit, "domain::unused")
            });
            observe(&rule, &refs)
        });
        let reached = observations
            .iter()
            .flat_map(|o| o.reached.iter().cloned())
            .collect();
        for observation in observations {
            assert_eq!(observation.findings(&rule, &reached).len(), 1);
        }
    }

    #[test]
    fn cross_crate_use_matches_the_compiler_unit_and_traverses_outside_the_selection() {
        let rule = Rule {
            from: "domain::api".into(),
            ..Default::default()
        };
        let mut refs = vec![
            declaration("app", "app::main", true),
            declaration("linked", "domain::api", false),
            call("app", "app::main", "app", "app::bridge"),
            call("app", "app::bridge", "unrelated", "domain::api"),
        ];
        let initial = observe(&rule, &refs);
        assert_eq!(initial.findings(&rule, &initial.reached).len(), 1);
        refs.push(call("app", "app::bridge", "linked", "domain::api"));
        let observed = observe(&rule, &refs);
        assert!(observed.findings(&rule, &observed.reached).is_empty());
    }
}
