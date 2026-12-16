use crate::judge::{Identity, Reference};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

// A library and binary can share their file, module name and call sites.
// Only observations of the same logical Cargo target can conflict.
pub(super) fn in_target(target: &str, site: u64) -> u64 {
    let mut hash = DefaultHasher::new();
    (target, site).hash(&mut hash);
    hash.finish()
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
    let mut gaps = BTreeMap::<u64, Rc<str>>::new();
    let mut guards = BTreeMap::<_, Counts>::new();
    for (range, label) in observations {
        let unit = range.start;
        let refs = &mut references[range];
        let mut local = BTreeMap::<_, BTreeMap<_, usize>>::new();
        for r in refs.iter_mut() {
            let template = r.occurrence.0;
            let instance = r.substitution.take();
            let mut evidence = std::mem::take(&mut r.conditional)
                .into_iter()
                .map(|(kind, value)| ((kind, 0), value))
                .collect::<Vec<_>>();
            let mut forwarded = std::mem::take(&mut r.forwarded);
            let unresolved = ambiguous.get(&template);
            if unresolved.is_none()
                && let Some(instance) = instance
            {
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
            let site = r.occurrence.0;
            if let Some(name) = unresolved {
                if prior.insert(site, unit).is_some_and(|other| other != unit) {
                    gaps.entry(site).or_insert_with(|| format!(
                        "driver_io_error: {name}: ambiguous conditional macro substitutions across units at {}:{}:{}, showing confirmed minimum counts", r.file, r.line, r.column
                    ).into());
                }
            } else {
                for (kind, value) in evidence {
                    let key = (site, kind, r.file.clone(), r.line, r.column);
                    *local.entry(key).or_default().entry(value).or_default() += 1;
                }
            }
        }
        for (key, observed) in local {
            guards.entry(key).or_default().observe(observed, &label);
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
    for ((site, _, file, line, column), counts) in guards {
        if counts.conflict() {
            gaps.entry(site).or_insert_with(|| format!(
                "driver_io_error: {}: incompatible conditional macro evidence across units at {file}:{line}:{column}, split the call sites and recheck", counts.label
            ).into());
        }
    }
    // A later unit can invalidate an earlier match. Keep this uncertainty
    // on every copy until a rule actually needs its occurrence count.
    if !gaps.is_empty() {
        for r in references {
            r.count_gap = gaps.get(&r.occurrence.0).cloned();
        }
    }
}

#[derive(Default)]
struct Counts {
    maxima: BTreeMap<u64, usize>,
    largest: usize,
    label: String,
}

impl Counts {
    fn observe(&mut self, values: BTreeMap<u64, usize>, label: &str) {
        self.largest = self.largest.max(values.values().sum());
        for (value, count) in values {
            let seen = self.maxima.entry(value).or_default();
            *seen = (*seen).max(count);
        }
        if self.label.is_empty() || label < self.label.as_str() {
            label.clone_into(&mut self.label);
        }
    }

    // AAB and ABB require incompatible copies. AAB already covers AB.
    // A conflict cannot establish a larger grantable count.
    fn conflict(&self) -> bool {
        self.maxima.values().sum::<usize>() > self.largest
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

#[test]
fn reconcile_repeated_witnesses_in_either_unit_order() {
    for (a, b, conflict) in [
        ("aab", "abb", true),
        ("aab", "ab", false),
        ("aab", "baa", false),
        ("ab", "bc", true),
    ] {
        for units in [[a, b], [b, a]] {
            let mut counts = Counts::default();
            for unit in units {
                let mut observed = BTreeMap::new();
                for witness in unit.bytes() {
                    *observed.entry(u64::from(witness)).or_default() += 1;
                }
                counts.observe(observed, unit);
            }
            assert_eq!(counts.conflict(), conflict, "{units:?}");
        }
    }
}
