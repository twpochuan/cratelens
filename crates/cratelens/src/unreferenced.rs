use crate::boundaries::valid_pattern;
use crate::judge::Reference;
use crate::report::{Finding, Severity};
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

mod sites;
pub(crate) use sites::ItemKey;
use sites::{Anchor, Graph, MacroRoots, Node, Site, derived_owner, item_key, written_owner};

type Candidate = (ItemKey, [String; 3]);

// A declaration without a portable owner may share its location with
// other expansions. Keep each unit's actual nodes until all runs arrive.
#[derive(Default)]
struct Members {
    declarations: usize,
    used: bool,
    possible: bool,
    absent: Vec<Candidate>,
}

#[derive(Default)]
pub(crate) struct Observation {
    pub roots: BTreeMap<String, BTreeSet<String>>,
    pub reached: BTreeSet<ItemKey>,
    candidates: BTreeMap<ItemKey, [String; 3]>,
    explicit: MacroRoots,
    possible: BTreeSet<ItemKey>,
    pending: BTreeMap<Site, BTreeMap<String, Members>>,
    confirmed: Vec<Candidate>,
    conditional: Vec<sites::ConditionalItem>,
    pub uncertain: bool,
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

pub(crate) fn observe(rule: &Rule, refs: &[Reference]) -> Observation {
    let mut graph = Graph::new();
    let mut labels = BTreeMap::new();
    let mut exposed = Graph::new();
    let mut entries = BTreeMap::<Node<'_>, BTreeSet<String>>::new();
    let mut exact = BTreeMap::<_, Vec<_>>::new();
    let mut exports = Vec::new();
    let mut declarations = BTreeMap::new();
    let mut alternatives = Vec::new();
    let selected = refs.iter().filter(|r| rule.include_tests || !r.test_unit);
    let workspace_units: BTreeSet<_> = selected.clone().map(|r| r.unit.as_str()).collect();
    for r in selected {
        let target = (r.target_unit.as_str(), r.target_index);
        let source = (r.unit.as_str(), r.source_index);
        if r.usage.is_some()
            || matches!(
                r.kind.as_str(),
                "api" | "api_hidden" | "usage_export" | "usage_signature"
            )
        {
            labels.insert(target, r.target.as_str());
        }
        if let Some(d) = &r.usage {
            if d.candidate || d.written_in.is_some() {
                declarations.insert(target, r);
            }
            for reason in &d.roots {
                if (reason != "publishable-api" || r.publishable_api)
                    && (reason != "test" || rule.include_tests)
                {
                    entries.entry(target).or_default().insert(reason.clone());
                }
            }
            for selector in &rule.roots {
                if !r.selected_by(selector) {
                    continue;
                }
                if r.categories.1 == "macro" && !selector.ends_with("**") {
                    exact
                        .entry((target.0, selector.as_str()))
                        .or_default()
                        .push(r);
                } else {
                    entries
                        .entry(target)
                        .or_default()
                        .insert(format!("explicit: {selector}"));
                }
            }
            if let Some((unit, name)) = &d.owner_type {
                graph.entry(target).or_default().insert((unit, *name));
                if r.categories.1 == "variant" {
                    exposed.entry(target).or_default().insert((unit, *name));
                }
            }
            for (unit, index) in &d.generated_by {
                graph.entry(target).or_default().insert((unit, *index));
            }
            if let Some(method) = &d.derived_in {
                graph.entry((target.0, *method)).or_default().insert(target);
            }
            if let Some(name) = &d.exposed_by {
                exposed.entry((target.0, *name)).or_default().insert(target);
            }
            if let Some((unit, name)) = &d.trait_member {
                let member = (unit.as_str(), *name);
                graph.entry(target).or_default().insert(member);
                if d.owner_type
                    .as_ref()
                    .is_none_or(|(unit, _)| unit != target.0)
                    && d.exposed_by.is_some()
                {
                    // A public trait can expose a result on a primitive or foreign type.
                    exposed.entry(member).or_default().insert(target);
                }
                if member.0 == target.0 {
                    // A trait declared in the implementation's crate can dispatch locally.
                    graph.entry(member).or_default().insert(target);
                } else if let Some((unit, name)) = &d.owner_type
                    && workspace_units.contains(unit.as_str())
                {
                    // A reachable receiver can be passed to an external trait, even implicitly.
                    graph.entry((unit, *name)).or_default().insert(target);
                } else {
                    entries
                        .entry(target)
                        .or_default()
                        .insert("potential-external-trait-dispatch".into());
                }
            }
        } else if r.kind == "usage_export" {
            let module = (source.0, r.module_index);
            // A macro may contribute the export itself, even when it
            // did not generate the declaration being exported.
            exposed.entry(module).or_default().extend([source, target]);
            exports.push((module, target, &r.source));
        } else if matches!(r.kind.as_str(), "api" | "api_hidden" | "usage_signature") {
            if !r.restricted_trait {
                exposed.entry(source).or_default().insert(target);
            }
        } else if (r.is_dependency() && !matches!(r.kind.as_str(), "import" | "reexport"))
            || r.kind == "construct"
        {
            graph.entry(source).or_default().insert(target);
        }
        let caller = if r.usage.is_some() { target } else { source };
        for &link in &r.route {
            graph.entry(caller).or_default().insert((source.0, link));
        }
        alternatives.extend(r.possible_route.iter().map(|&i| (caller, (source.0, i))));
    }
    // Only a public route can expose a signature. A workspace-only
    // dependency can still supply a public type through a facade.
    let seeds = entries
        .iter()
        .filter_map(|(node, reasons)| reasons.contains("publishable-api").then_some(*node))
        .collect();
    let visible = visit(&exposed, seeds);
    for (module, target, name) in exports {
        if visible.contains(&module) {
            entries
                .entry(target)
                .or_default()
                .insert(format!("public-reexport: {name}"));
        }
    }
    for node in visible {
        entries
            .entry(node)
            .or_insert_with(|| BTreeSet::from(["public-signature".into()]));
    }
    let mut explicit = MacroRoots::resolve(&exact, &mut entries);
    let reached = visit(&graph, entries.keys().copied().collect());
    for ((unit, name), group) in exact {
        if group.len() > 1 {
            explicit.observe(unit, name, &group, &graph, &reached);
        }
    }
    // Only declarations whose use depends on the unresolved path
    // lose their absence proof. A dead caller cannot introduce a gap.
    let mut seeds = Vec::new();
    for (from, to) in alternatives {
        graph.entry(from).or_default().insert(to);
        if reached.contains(&from) {
            seeds.push(to);
        }
    }
    let possible = visit(&graph, seeds);
    let mut result = Observation {
        explicit,
        ..Observation::default()
    };
    for (node, reasons) in entries {
        if let Some(&symbol) = labels.get(&node) {
            result
                .roots
                .entry(symbol.into())
                .or_default()
                .extend(reasons);
        }
    }
    for (&node, &reference) in &declarations {
        if !reference.usage.as_ref().is_some_and(|d| d.candidate) {
            continue;
        }
        let key = item_key(reference);
        let used = reached.contains(&node);
        let selected = reference.selected_by(&rule.from);
        let ambiguous = selected && !used && possible.contains(&node);
        let mut conditional = |site: &ItemKey, owner: &Option<Anchor>| {
            if (selected || used)
                && let Some(copy) = &reference.count_evidence
            {
                result
                    .conditional
                    .push(((site.clone(), owner.clone()), used, copy.clone()));
            }
        };
        let symbol = reference.target_key.name(&reference.target);
        let paths = || {
            [
                reference.declaration(),
                symbol.into(),
                reference.target.clone(),
            ]
        };
        if reference.needs_anchor() {
            let anchor = written_owner(&declarations, reference)
                .or_else(|| derived_owner(&declarations, reference));
            let leaf = reference
                .usage
                .as_ref()
                .and_then(|d| d.written_in.as_ref())
                .map(|(_, name)| name.as_str())
                .unwrap_or_else(|| symbol.rsplit("::").next().unwrap_or(""));
            let mut site = key.clone();
            site.name.0 = reference.owner_path(&format!("{}:{leaf}", reference.categories.1));
            conditional(&site, &anchor);
            let members = result
                .pending
                .entry((site, anchor))
                .or_default()
                .entry(node.0.into())
                .or_default();
            members.declarations += 1;
            members.used |= used;
            members.possible |= ambiguous;
            if selected && !used && !ambiguous {
                members.absent.push((key, paths()));
            }
            continue;
        }
        conditional(&key, &None);
        if used {
            result.reached.insert(key.clone());
        } else if ambiguous {
            result.possible.insert(key.clone());
        }
        if selected {
            result.candidates.insert(key, paths());
        }
    }
    result
}

impl Observation {
    pub fn contains_root(&self, selector: &str) -> bool {
        let reason = format!("explicit: {selector}");
        self.explicit.contains(selector)
            || self.roots.values().any(|reasons| reasons.contains(&reason))
    }

    // Resolve only the absence claims that lack a proven portable key.
    // One node cannot hide a sibling in its own compilation. A different
    // unit's use may refer to either sibling, so never pair them by order.
    pub fn reconcile<'a>(
        observations: impl Iterator<Item = &'a mut Self>,
        rule: &str,
        reached: &BTreeSet<ItemKey>,
    ) -> Vec<String> {
        let mut runs: Vec<_> = observations.collect();
        if let Some(name) = MacroRoots::unresolved(runs.iter().map(|run| &run.explicit)) {
            let gap = format!(
                "{rule}: shadowed explicit macro root {name}. Give it a unique name in a required build and recheck."
            );
            for run in runs {
                run.uncertain = true;
                run.candidates.clear();
            }
            return vec![gap];
        }
        let mut groups = BTreeMap::<Site, Vec<(usize, Members)>>::new();
        for (i, run) in runs.iter_mut().enumerate() {
            for (site, units) in std::mem::take(&mut run.pending) {
                groups
                    .entry(site)
                    .or_default()
                    .extend(units.into_values().map(|m| (i, m)));
            }
        }
        let mut gaps = sites::declaration_gaps(rule, runs.iter().map(|run| &run.conditional));
        let mut ambiguous = false;
        for ((site, owner), units) in groups {
            let location = site.location;
            let used = units.iter().filter(|(_, m)| m.used).count();
            match owner {
                Some(Anchor::Derived(key)) if reached.contains(&key) => continue,
                // Match only one written item per build with the same
                // proven owner, kind, name and location. Never grant it.
                Some(Anchor::Written(_))
                    if used > 0 && units.iter().all(|(_, m)| m.declarations == 1) =>
                {
                    continue;
                }
                _ => {}
            }
            let possible = units.iter().filter(|(_, m)| m.possible).count();
            ambiguous |= possible > 0;
            if units.iter().any(|(_, m)| {
                !m.absent.is_empty()
                    && (used > usize::from(m.used) || possible > usize::from(m.possible))
            }) {
                gaps.push(format!(
                    "{rule}: cannot distinguish declarations at {}:{}:{} across builds. Give them distinct names or source sites and recheck.",
                    location.file, location.line, location.column
                ));
                continue;
            }
            // The greatest simultaneous multiplicity is a confirmed minimum.
            let mut per_run = BTreeMap::<usize, Vec<Candidate>>::new();
            for (i, mut m) in units {
                m.absent.sort();
                let largest = per_run.entry(i).or_default();
                if m.absent.len() > largest.len()
                    || (m.absent.len() == largest.len() && m.absent < *largest)
                {
                    *largest = m.absent;
                }
            }
            for (i, members) in per_run {
                runs[i].confirmed.extend(members);
            }
        }
        let possible: BTreeSet<_> = runs
            .iter()
            .flat_map(|r| r.possible.difference(reached).cloned())
            .collect();
        if ambiguous || !possible.is_empty() {
            for run in &mut runs {
                run.candidates.retain(|key, _| !possible.contains(key));
            }
            gaps.push(format!("{rule}: ambiguous macro imports could affect usage. Qualify the macro call or use an explicit import and recheck."));
        }
        for run in runs {
            run.uncertain = !gaps.is_empty();
        }
        gaps
    }

    pub fn findings(&self, rule: &Rule, reached: &BTreeSet<ItemKey>) -> Vec<Finding> {
        self.candidates
            .iter()
            .filter(|(key, _)| !reached.contains(key))
            .chain(self.confirmed.iter().map(|(item, paths)| (item, paths)))
            .map(|(item, [source, symbol, display])| Finding {
                paths: Some(crate::report::Paths {
                    source: display.clone(),
                    target: display.clone(),
                    origin: "source".into(),
                }),
                rule: rule.id.clone(),
                kind: "unreferenced".into(),
                source: source.clone(),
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
mod tests;
