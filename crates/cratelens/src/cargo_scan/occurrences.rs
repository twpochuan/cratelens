use crate::judge::{Identity, Reference};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};

// One supplied type covers the first forwarded position. The position
// can differ across Cargo units. Compare the maximum multiplicity at
// each position before and after that deduction. Never add a guessed
// count to a waiver, even when the total number of inputs is known.
#[derive(Default)]
pub(super) struct Defaults(BTreeMap<String, Positions>);

#[derive(Default)]
struct Positions {
    arguments: usize,
    slots: BTreeMap<u64, (usize, usize)>,
}

impl Defaults {
    pub(super) fn observe(&mut self, unit: String, inputs: BTreeMap<String, Vec<(u64, bool)>>) {
        for (site, uses) in inputs {
            let group = self.0.entry(format!("{unit}: {site}")).or_default();
            let supplied = uses.iter().filter(|(_, counted)| !counted).count();
            group.arguments = group.arguments.max(supplied);
            let mut local = BTreeMap::new();
            for (position, counted) in uses {
                let (total, extra) = local.entry(position).or_insert((0, 0));
                *total += 1;
                *extra += usize::from(counted);
            }
            let slots = &mut group.slots;
            for (position, (total, extra)) in local {
                let (all, paid) = slots.entry(position).or_default();
                *all = (*all).max(total);
                *paid = (*paid).max(extra);
            }
        }
    }

    pub(super) fn check(self, gaps: &mut Vec<String>) {
        for (site, group) in self.0 {
            if group
                .slots
                .values()
                .map(|(total, extra)| total - extra)
                .sum::<usize>()
                != group.arguments
            {
                gaps.push(format!("driver_io_error: conflicting callback parameters across builds for {site}. Exact counts are unavailable. Spell out the callback type and recheck"));
            }
        }
    }
}

// A test harness can add a namesake before or after a shared producer.
// Reconcile only compiler-identified macros in the same Cargo target.
// Source and template locations still separate the actual declarations.
fn shadows(references: &mut [Reference]) {
    let mut conflicts = BTreeMap::<_, BTreeSet<_>>::new();
    for r in references.iter() {
        if let (Some(owner), Identity::Shadowed(name)) = (&r.target_owner, &r.target_key) {
            conflicts
                .entry(owner.clone())
                .or_default()
                .insert(name.clone());
        }
    }
    if conflicts.is_empty() {
        return;
    }
    for r in references {
        for (owner, key, raw, is_macro) in [
            (
                &r.owner,
                &mut r.source_key,
                &r.source,
                r.categories.0 == "macro",
            ),
            (
                &r.target_owner,
                &mut r.target_key,
                &r.target,
                r.categories.1 == "macro",
            ),
            (&r.origin_owner, &mut r.origin_key, &r.origin, true),
        ] {
            // A binary can import its same-named library. Its external
            // spelling still refers to this owner's shadowed macro.
            if is_macro
                && matches!(key, Identity::Plain | Identity::Named(_))
                && let Some(scope) = owner
                && conflicts
                    .get(scope)
                    .is_some_and(|names| names.contains(raw))
            {
                *key = Identity::Shadowed(raw.clone());
            }
        }
    }
}

// Intersect paths only within an already matched direct identity. An
// observation with no forwarded inputs must also participate.
pub(super) fn reconcile(
    references: &mut [Reference],
    gaps: &mut Vec<String>,
    observations: Vec<(std::ops::Range<usize>, String)>,
    ambiguous: BTreeMap<u64, String>,
) {
    shadows(references);
    let mut routes = BTreeMap::<u64, BTreeSet<u64>>::new();
    for r in references.iter() {
        if let Some(instance) = r.substitution {
            routes
                .entry(instance)
                .and_modify(|common| {
                    common.retain(|p| {
                        r.forwarded
                            .binary_search_by_key(p, |&(path, _)| path)
                            .is_ok()
                    })
                })
                .or_insert_with(|| r.forwarded.iter().map(|&(path, _)| path).collect());
        }
    }
    let mut prior = BTreeMap::new();
    let mut guards = BTreeMap::<_, (BTreeSet<u64>, usize, String)>::new();
    for (range, label) in observations {
        let unit = range.start;
        let refs = &mut references[range];
        let mut local = BTreeMap::<_, BTreeSet<_>>::new();
        for r in refs.iter_mut() {
            let template = r.occurrence.0;
            let instance = r.substitution.take();
            let mut evidence = std::mem::take(&mut r.conditional)
                .into_iter()
                .map(|(kind, value)| ((kind, 0), value))
                .collect::<Vec<_>>();
            let mut forwarded = std::mem::take(&mut r.forwarded);
            if let Some(unit_label) = ambiguous.get(&template) {
                if prior
                    .insert(template, unit)
                    .is_some_and(|other| other != unit)
                {
                    gaps.push(format!(
                        "driver_io_error: {unit_label}: ambiguous conditional macro substitutions across units at {}:{}:{}, showing confirmed minimum counts", r.file, r.line, r.column
                    ));
                }
            } else if let Some(instance) = instance {
                // A constant arm can erase the common path of two other
                // observations. Retain their evidence for conflict checks.
                forwarded.retain(|&(path, value)| {
                    if routes[&instance].contains(&path) {
                        true
                    } else {
                        evidence.push(((3, path), value));
                        false
                    }
                });
                let mut hash = DefaultHasher::new();
                (instance, forwarded).hash(&mut hash);
                r.occurrence.0 = hash.finish();
            }
            // A macro can use one argument for several aliases. Keep
            // effective leaf names, never rustc's per-unit binding IDs.
            if let Some(leaf) = &r.import_leaf {
                let mut hash = DefaultHasher::new();
                (r.occurrence.0, leaf).hash(&mut hash);
                r.occurrence.0 = hash.finish();
            }
            for (kind, value) in evidence {
                local
                    .entry((r.occurrence.0, kind, r.file.clone(), r.line, r.column))
                    .or_default()
                    .insert(value);
            }
        }
        for (key, observed) in local {
            let (all, largest, name) = guards.entry(key).or_default();
            *largest = (*largest).max(observed.len());
            all.extend(observed);
            if name.is_empty() || label < *name {
                name.clone_from(&label);
            }
        }
        // Two references in one unit can have the same displayed location
        // and different routes. Preserve both before combining units.
        // Rank by the paths available to selectors. A private compiler
        // index can change between a normal build and its test harness.
        refs.sort_unstable_by(|a, b| site(a).cmp(&site(b)).then_with(|| a.via.cmp(&b.via)));
        for group in refs.chunk_by_mut(|a, b| site(a) == site(b)) {
            for (rank, r) in group.iter_mut().enumerate() {
                r.occurrence.1 = rank;
            }
        }
    }
    for ((_, _, file, line, column), (all, largest, label)) in guards {
        if all.len() > largest {
            gaps.push(format!(
                "driver_io_error: {label}: incompatible conditional macro evidence across units at {file}:{line}:{column}, split the call sites and recheck"
            ));
        }
    }
}

fn site(r: &Reference) -> impl Ord + '_ {
    (
        (&r.file, r.line, r.column),
        (&r.owner, &r.target_owner, &r.origin_owner),
        &r.categories,
        r.source_key.name(&r.source),
        r.target_key.name(&r.target),
        &r.kind,
        r.origin_key.name(&r.origin),
        r.occurrence.0,
    )
}
