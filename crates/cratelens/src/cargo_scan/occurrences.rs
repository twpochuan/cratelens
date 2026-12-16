use crate::judge::{Conditional, Identity, Reference};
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
    ambiguous: BTreeSet<u64>,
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
    let mut repeated = 0;
    for (range, label) in observations {
        let unit = range.start;
        let refs = &mut references[range];
        let label: Rc<str> = label.into();
        for r in refs.iter_mut() {
            let template = r.occurrence.0;
            let instance = r.substitution.take();
            let mut evidence = std::mem::take(&mut r.conditional)
                .into_iter()
                .map(|(kind, value)| ((kind, 0), value))
                .collect::<Vec<_>>();
            let mut forwarded = std::mem::take(&mut r.forwarded);
            let mixed = ambiguous.contains(&template);
            let unresolved = mixed && instance.is_none();
            if let Some(instance) = instance {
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
                if mixed {
                    // An unmatched sibling needs the shared count. A rule
                    // selecting only resolved copies can still compare them.
                    evidence.push(((6, 0), hash.finish()));
                } else {
                    r.occurrence.0 = hash.finish();
                }
            }
            // A macro can use one argument for several aliases. Keep
            // effective leaf names, never rustc's per-unit binding IDs.
            if let Some(leaf) = &r.import_leaf {
                let mut hash = DefaultHasher::new();
                (r.occurrence.0, leaf).hash(&mut hash);
                r.occurrence.0 = hash.finish();
            }
            // Keep conflicting evidence local to each observation until
            // the rule has selected the references it actually combines.
            if unresolved || !evidence.is_empty() {
                r.count_evidence = Some(Rc::new(Conditional {
                    unit,
                    label: label.clone(),
                    unresolved,
                    inputs: evidence,
                }));
            }
        }
        // Preserve every copy for cycle edges. A rule can select only
        // some routes, so give each repeated site a scan-local group
        // for numbering its matches independently in this unit.
        refs.sort_unstable_by(|a, b| site(a).cmp(&site(b)).then_with(|| a.via.cmp(&b.via)));
        for group in refs.chunk_by_mut(|a, b| site(a) == site(b)) {
            if group.len() < 2 {
                continue;
            }
            repeated += 1;
            for (rank, r) in group.iter_mut().enumerate() {
                r.repeated_site = Some(repeated);
                r.occurrence.1 = rank;
            }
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
