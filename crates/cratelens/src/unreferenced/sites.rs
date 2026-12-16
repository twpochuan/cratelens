use crate::judge::{Conditional, Copies, Reference, ScanName};
use crate::report::Location;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

// Unit IDs distinguish crate targets and applied configurations during graph traversal.
// The source identity below reconciles the same declaration across those compilations.
pub(super) type Node<'a> = (&'a str, u32);
pub(super) type Graph<'a> = BTreeMap<Node<'a>, BTreeSet<Node<'a>>>;

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct ItemKey {
    pub(super) name: ScanName,
    pub(super) location: Location,
    // Separate templates within this scan, never across edits.
    template: u64,
}

pub(super) fn item_key(def: &Reference) -> ItemKey {
    ItemKey {
        name: def.scan_name(),
        location: def.location(),
        template: def.occurrence.0,
    }
}

pub(super) type ConditionalItem = (Site, bool, Rc<Conditional>);

// An actual use can hide a different declaration across scenarios.
// Counts for entirely unused declarations have separate scenario budgets.
pub(super) fn declaration_gaps<'a>(
    rule: &str,
    runs: impl Iterator<Item = &'a Vec<ConditionalItem>> + Clone,
) -> Vec<String> {
    let live: BTreeSet<_> = runs
        .clone()
        .flatten()
        .filter_map(|(site, used, _)| used.then_some(site))
        .collect();
    let mut groups = BTreeMap::<_, (bool, Copies)>::new();
    for (scenario, items) in runs.enumerate() {
        let local: BTreeSet<_> = items
            .iter()
            .filter_map(|(site, used, _)| used.then_some(site))
            .collect();
        for (site, used, copy) in items {
            // A normal unit can establish use for its test build. Compare
            // across scenarios only when a scenario needs another's use.
            let mut observe = |budget, missing| {
                let (needed, copies) = groups.entry((site, budget)).or_default();
                *needed |= missing;
                copies.observe(scenario, copy);
            };
            observe(Some(scenario), !used);
            if live.contains(site) {
                observe(None, !local.contains(site));
            }
        }
    }
    let mut gaps = BTreeSet::new();
    for ((site, _), (needed, copies)) in groups {
        if needed && copies.conflict().is_some() {
            let loc = &site.0.location;
            gaps.insert(format!(
                "{rule}: conflicting conditional macro declarations at {}:{}:{}, showing confirmed minimum counts. Give them distinct names or source sites and recheck.",
                loc.file, loc.line, loc.column
            ));
        }
    }
    gaps.into_iter().collect()
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Anchor {
    Derived(ItemKey),
    Written(Vec<ItemKey>),
}

pub(super) type Site = (ItemKey, Option<Anchor>);

// Retain the enclosing declaration chain for ordinary block items.
// Siblings can be renumbered by cfg. Their written sites cannot move
// during the check, but are never portable allowances.
pub(super) fn written_owner(
    definitions: &BTreeMap<Node<'_>, &Reference>,
    r: &Reference,
) -> Option<Anchor> {
    if r.written_macro() {
        return Some(Anchor::Written(vec![item_key(r)]));
    }
    let mut chain = Vec::new();
    let mut item = r;
    for _ in 0..32 {
        let (parent, name) = item.usage.as_ref()?.written_in.as_ref()?;
        if item.origin_unit.is_some() {
            return None;
        }
        chain.push(ItemKey {
            name: (format!("{}:{name}", item.categories.1), vec![]),
            location: item.location(),
            template: item.occurrence.0,
        });
        item = definitions.get(&(r.target_unit.as_str(), *parent))?;
        if !item.needs_anchor() {
            chain.push(item_key(item));
            return Some(Anchor::Written(chain));
        }
    }
    None
}

// Only follow compiler-proven derive relations within one unit. A used
// macro or same-site sibling does not make all its products reachable.
pub(super) fn derived_owner(
    definitions: &BTreeMap<Node<'_>, &Reference>,
    r: &Reference,
) -> Option<Anchor> {
    let mut parent = r.usage.as_ref()?.derived_in?;
    for _ in 0..32 {
        let def = definitions.get(&(r.target_unit.as_str(), parent))?;
        if !def.needs_anchor() {
            return Some(Anchor::Derived(item_key(def)));
        }
        if let Some(anchor) = written_owner(definitions, def) {
            return Some(anchor);
        }
        parent = def.usage.as_ref()?.derived_in?;
    }
    None
}

// Keep only exact macro selectors. A compiler suffix can move between
// declarations, while a written site stays fixed throughout one scan.
#[derive(Default)]
pub(super) struct MacroRoots {
    anchors: BTreeSet<(String, ItemKey)>,
    live: BTreeSet<(String, ItemKey)>,
    collisions: Vec<(String, Vec<(ItemKey, bool)>)>,
}

impl MacroRoots {
    pub(super) fn resolve<'a>(
        groups: &BTreeMap<(&'a str, &str), Vec<&'a Reference>>,
        entries: &mut BTreeMap<Node<'a>, BTreeSet<String>>,
    ) -> Self {
        let mut evidence = Self::default();
        for ((unit, name), group) in groups {
            if let [r] = group.as_slice() {
                entries
                    .entry((unit, r.target_index))
                    .or_default()
                    .insert(format!("explicit: {name}"));
                if r.written_macro() {
                    evidence.anchors.insert(((*name).into(), item_key(r)));
                }
            }
        }
        for ((unit, name), group) in groups {
            if group.len() > 1 {
                for r in group {
                    if r.written_macro()
                        && evidence.anchors.contains(&((*name).into(), item_key(r)))
                    {
                        entries
                            .entry((unit, r.target_index))
                            .or_default()
                            .insert(format!("explicit: {name}"));
                    }
                }
            }
        }
        evidence
    }

    pub(super) fn observe(
        &mut self,
        unit: &str,
        name: &str,
        group: &[&Reference],
        graph: &Graph<'_>,
        reached: &BTreeSet<Node<'_>>,
    ) {
        let mut sites = Vec::new();
        for r in group {
            let node = (unit, r.target_index);
            let key = item_key(r);
            if reached.contains(&node) && r.written_macro() {
                self.live.insert((name.into(), key.clone()));
            }
            // A root proven only by another scenario can identify the
            // declaration but cannot retroactively visit conditional edges.
            let pending = graph
                .get(&node)
                .is_some_and(|edges| !edges.is_subset(reached));
            sites.push((key, pending));
        }
        self.collisions.push((name.into(), sites));
    }

    pub(super) fn contains(&self, selector: &str) -> bool {
        self.collisions.iter().any(|(name, _)| name == selector)
    }

    pub(super) fn unresolved<'a>(runs: impl Iterator<Item = &'a Self>) -> Option<&'a str> {
        let mut anchors = BTreeSet::new();
        let mut live = BTreeSet::new();
        let mut collisions = Vec::new();
        for run in runs {
            anchors.extend(run.anchors.iter().map(|(name, key)| (name, key)));
            live.extend(run.live.iter().map(|(name, key)| (name, key)));
            collisions.extend(&run.collisions);
        }
        for (name, group) in collisions {
            // Independent callers may already account for both siblings.
            if group
                .iter()
                .all(|(key, pending)| !pending && live.contains(&(name, key)))
            {
                continue;
            }
            let mut matches = group
                .iter()
                .filter(|(key, _)| anchors.contains(&(name, key)));
            if !matches!(matches.next(), Some((_, false))) || matches.next().is_some() {
                return Some(name);
            }
        }
        None
    }
}
