use crate::report::{EvidenceKey, Finding, Location};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

// Store only observations that can disprove a match. The ordinal is
// private to one Cargo scan and never participates in an allowance.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Conditional {
    pub unit: usize,
    pub label: Rc<str>,
    pub unresolved: bool,
    // Private evidence kinds: emitted cfg (0), projection (1), nested
    // expansion (2), forwarded path (3), outer and nested predicates
    // (4, 5), resolved substitution (6), stable sibling position (7)
    // and branch inputs at selected (8) or matching ordinary sites
    // (9 individually and 10 for the complete nested path).
    pub inputs: Vec<((u8, u64), u64)>,
}

#[derive(Default)]
pub(crate) struct Copies {
    units: BTreeMap<(usize, usize), Vec<Rc<Conditional>>>,
}

impl Copies {
    pub(crate) fn observe(&mut self, scenario: usize, copy: &Rc<Conditional>) {
        self.units
            .entry((scenario, copy.unit))
            .or_default()
            .push(copy.clone());
    }

    pub(crate) fn conflict(&self) -> Option<&'static str> {
        if self.units.len() < 2 {
            return None;
        }
        let mut guards = BTreeMap::<_, Counts<u64>>::new();
        let mut total = 0;
        for copies in self.units.values() {
            let mut local = BTreeMap::<_, BTreeMap<_, usize>>::new();
            total += copies.len();
            for copy in copies {
                if copy.unresolved {
                    return Some("ambiguous conditional macro substitutions");
                }
                for &(kind, value) in &copy.inputs {
                    *local.entry(kind).or_default().entry(value).or_default() += 1;
                }
            }
            for (kind, values) in local {
                guards.entry(kind).or_default().observe(values);
            }
        }
        const CONFLICT: &str = "incompatible conditional macro evidence";
        if guards.values().any(Counts::conflict) {
            return Some(CONFLICT);
        }
        if guards.len() < 2 {
            return None;
        }
        // Each copy emits at most one value per (kind, path). Equal
        // columns can hide a swap of (A,X), (B,Y) to (A,Y), (B,X).
        let common = guards
            .iter()
            .filter_map(|(k, c)| (c.total == total).then_some(*k))
            .collect::<BTreeSet<_>>();
        let mut groups = BTreeMap::new();
        for (unit, copies) in self.units.values().enumerate() {
            for copy in copies {
                let mut row = copy
                    .inputs
                    .iter()
                    .filter(|(k, _)| common.contains(k))
                    .copied()
                    .collect::<Vec<_>>();
                row.sort_unstable();
                groups
                    .entry(row)
                    .or_insert_with(BTreeMap::new)
                    .entry(unit)
                    .or_insert_with(Vec::new)
                    .push(copy.as_ref());
            }
        }
        // As in Counts, one unit must cover every row at its peak
        // multiplicity. Retain the groups for the partial observations.
        let mut required = 0;
        for units in groups.values() {
            required += units.values().map(Vec::len).max().unwrap_or_default();
            if common.len() < guards.len() && sparse_conflict(units, &common) {
                return Some(CONFLICT);
            }
        }
        self.units
            .values()
            .all(|u| u.len() < required)
            .then_some(CONFLICT)
    }

    pub(crate) fn gap(&self, at: &Location) -> Option<String> {
        let cause = self.conflict()?;
        let label = self
            .units
            .values()
            .flatten()
            .map(|c| c.label.as_ref())
            .min()?;
        Some(format!(
            "driver_io_error: {label}: {cause} across units at {}:{}:{}, showing confirmed minimum counts. Split the call sites and recheck",
            at.file, at.line, at.column
        ))
    }
}

// A separate occurrence missing several inputs must not erase a complete
// set of observations at a different position. Compare within each group
// of equal common inputs once, without searching combinations of columns.
fn sparse_conflict(
    units: &BTreeMap<usize, Vec<&Conditional>>,
    common: &BTreeSet<(u8, u64)>,
) -> bool {
    if units.len() < 2 {
        return false;
    }
    let scalar = |kind| matches!(kind, 0..=2 | 4..=8 | 10);
    let mut present = BTreeMap::new();
    let mut pair_paths = true;
    for (unit, copies) in units {
        for (i, copy) in copies.iter().enumerate() {
            let (mut branches, mut paths) = (0, 0);
            for &(key, _) in &copy.inputs {
                if !common.contains(&key) {
                    present.entry(key).or_insert_with(Vec::new).push((*unit, i));
                    branches += usize::from(key.0 == 9);
                    paths += usize::from(key.0 == 3);
                }
            }
            pair_paths &= branches <= 1 || paths <= 1;
        }
    }
    // Compare columns observed on exactly the same copies together.
    // The indices identify shared observations, never a match across units.
    let mut groups = BTreeMap::new();
    let mut columns = BTreeMap::new();
    let mut comparable = BTreeSet::new();
    for (key, seen) in present {
        if key.0 == 9 && seen.windows(2).any(|w| w[0].0 != w[1].0) {
            comparable.insert(key);
        }
        let id = groups.len();
        columns.insert(key, *groups.entry(seen).or_insert(id));
    }
    let mut rows = BTreeMap::<_, Counts<_>>::new();
    let mut sparse = BTreeMap::<_, Counts<u64>>::new();
    for copies in units.values() {
        let mut local = BTreeMap::<_, BTreeMap<_, usize>>::new();
        let mut partial = BTreeMap::<_, BTreeMap<_, usize>>::new();
        for copy in copies {
            let mut row = BTreeMap::new();
            // A branch can identify a forwarded input. The reverse
            // can mistake a missing input for a change of position.
            // Avoid a product of two variable-length lists.
            let (mut branches, anchors): (Vec<_>, Vec<_>) = copy
                .inputs
                .iter()
                .filter(|(key, _)| (scalar(key.0) || key.0 == 9) && columns.contains_key(key))
                .copied()
                .partition(|(key, _)| key.0 == 9);
            for &(key, value) in &copy.inputs {
                let Some(&group) = columns.get(&key) else {
                    continue;
                };
                row.entry(group).or_insert_with(Vec::new).push((key, value));
                let peers = if scalar(key.0) || (key.0 == 3 && pair_paths) {
                    &branches[..]
                } else {
                    &[]
                };
                for &(anchor, position) in anchors.iter().chain(peers) {
                    if columns[&anchor] != group {
                        *partial
                            .entry((key, anchor, position))
                            .or_default()
                            .entry(value)
                            .or_default() += 1;
                    }
                }
            }
            // Different wrappers can mask a shared outer path. Compare
            // complete observations of the branches visible across units.
            if comparable.len() > 1 {
                branches.retain(|(key, _)| comparable.contains(key));
                if branches.len() == comparable.len() {
                    row.insert(groups.len(), branches);
                }
            }
            for (group, mut values) in row {
                values.sort_unstable();
                *local.entry(group).or_default().entry(values).or_default() += 1;
            }
        }
        for (group, values) in local {
            rows.entry(group).or_default().observe(values);
        }
        for (key, values) in partial {
            sparse.entry(key).or_default().observe(values);
        }
    }
    rows.values().any(Counts::conflict) || sparse.values().any(Counts::conflict)
}

// Compare observations only where the rule combines counts. The compiler
// may resolve two copies of the same template to different definitions.
// Cyclic edges instead combine sites on one logical direction.
#[derive(Default)]
pub(crate) struct CountChecks {
    ranks: BTreeMap<(String, usize), usize>,
    matched: BTreeMap<(String, EvidenceKey, Location, u64), Copies>,
}

impl CountChecks {
    pub(crate) fn hit(
        &mut self,
        hit: &mut Finding,
        repeated_site: Option<usize>,
        copy: Option<&Rc<Conditional>>,
    ) {
        // An unmatched alias in one unit cannot shift a matched copy
        // to a new rank and inflate the allowance across builds.
        if let Some(site) = repeated_site {
            let rank = self.ranks.entry((hit.rule.clone(), site)).or_default();
            hit.occurrence.1 = *rank;
            *rank += 1;
        }
        if let Some(copy) = copy {
            let key = hit.evidence_key(&hit.source, &hit.target);
            let at = hit.location.clone().expect("reference location");
            self.matched
                .entry((hit.rule.clone(), key, at, hit.occurrence.0))
                .or_default()
                .observe(0, copy);
        }
    }

    pub(crate) fn finish(self, gaps: &mut BTreeSet<String>) {
        gaps.extend(
            self.matched
                .into_iter()
                .filter_map(|((_, _, at, _), copies)| copies.gap(&at)),
        );
    }
}

#[derive(Default)]
struct Counts<T> {
    maxima: BTreeMap<T, usize>,
    largest: usize,
    total: usize,
}

impl<T: Ord> Counts<T> {
    fn observe(&mut self, values: BTreeMap<T, usize>) {
        let n = values.values().sum();
        self.total += n;
        self.largest = self.largest.max(n);
        for (value, count) in values {
            let seen = self.maxima.entry(value).or_default();
            *seen = (*seen).max(count);
        }
    }

    // AAB and ABB require incompatible copies. AAB already covers AB.
    // A conflict cannot establish a larger grantable count.
    fn conflict(&self) -> bool {
        self.maxima.values().sum::<usize>() > self.largest
    }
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
                counts.observe(observed);
            }
            assert_eq!(counts.conflict(), conflict, "{units:?}");
        }
    }
}

#[test]
fn compare_pairs_independently_of_input_order_and_optional_columns() {
    let first = [(0, 0), (1, 1), (0, 0)];
    for (next, conflict) in [
        ([(1, 1), (0, 0), (0, 0)], false),
        ([(0, 1), (0, 0), (1, 0)], true),
    ] {
        let mut copies = Copies::default();
        for (unit, pairs) in [first, next].into_iter().enumerate() {
            for (index, (block, guard)) in pairs.into_iter().enumerate() {
                let mut inputs = vec![((7, 0), block), ((4, 0), guard)];
                if unit == 0 {
                    inputs.reverse();
                    if index == 0 {
                        inputs.push(((3, 1), 42));
                    }
                }
                copies.observe(
                    0,
                    &Rc::new(Conditional {
                        unit,
                        inputs,
                        unresolved: false,
                        label: "build".into(),
                    }),
                );
            }
        }
        assert_eq!(copies.conflict().is_some(), conflict);
    }
}

#[test]
fn compare_surviving_guards_within_shared_positions() {
    // A missing guard is not a value. It can move between two blocks
    // without proving a conflict. An unrelated block cannot hide a swap.
    let x = Some(1);
    let y = Some(2);
    for (blocks, first, next, conflict) in [
        ([0, 1, 2], [x, None, None], [None, x, None], false),
        ([0, 1, 2], [x, y, None], [y, x, None], true),
        ([0, 1, 2], [x, y, None], [x, y, None], false),
        ([0, 0, 1], [x, y, None], [y, None, None], false),
        ([0, 0, 1], [x, None, None], [None, x, None], false),
        ([0, 0, 1], [x, None, y], [None, y, x], true),
    ] {
        for units in [[first, next], [next, first]] {
            let mut copies = Copies::default();
            for (unit, guards) in units.into_iter().enumerate() {
                for (block, guard) in blocks.into_iter().zip(guards) {
                    let mut inputs = vec![((7, 0), block)];
                    inputs.extend(guard.map(|value| ((4, 0), value)));
                    copies.observe(
                        0,
                        &Rc::new(Conditional {
                            unit,
                            inputs,
                            unresolved: false,
                            label: "build".into(),
                        }),
                    );
                }
            }
            assert_eq!(copies.conflict().is_some(), conflict, "{units:?}");
        }
    }
}

#[test]
fn sparse_inputs_keep_pairs_but_do_not_impute_missing_values() {
    for (position, guard) in [(7, 4), (8, 4), (5, 0), (9, 4), (9, 3), (9, 9)] {
        let a = ((position, 0), 1);
        let b = ((position, 0), 2);
        let path = u64::from(guard == 9);
        let x = ((guard, path), 3);
        let y = ((guard, path), 4);
        let u = ((3, 1), 5);
        for (next, conflict) in [
            ([vec![u, x, a], vec![b, y]], false),
            ([vec![u, y, a], vec![b, x]], true),
        ] {
            for shared in [false, true] {
                let mut copies = Copies::default();
                for (unit, pair) in [[vec![a, x], vec![b, y, u]], next.clone()]
                    .into_iter()
                    .enumerate()
                {
                    // Each branch can be missing independently.
                    let extra = if guard == 9 { vec![a, u] } else { vec![u] };
                    for mut inputs in pair.into_iter().chain([extra, vec![x]]) {
                        if shared {
                            inputs.push(((1, 0), 6));
                        }
                        copies.observe(
                            0,
                            &Rc::new(Conditional {
                                unit,
                                inputs,
                                unresolved: false,
                                label: "build".into(),
                            }),
                        );
                    }
                }
                assert_eq!(copies.conflict().is_some(), conflict);
            }
        }
    }
}

#[test]
fn common_inputs_within_a_group_keep_their_joint_counts() {
    // Every pair of the three inputs has identical counts. Only the
    // complete row shows the swap. Neither an optional path nor a
    // separate entry without these inputs can erase the evidence.
    for changed in [false, true] {
        for reverse in [false, true] {
            let mut copies = Copies::default();
            for unit in 0..2 {
                for n in 0..5 {
                    let mut inputs = vec![((4, 0), u64::from(n == 4))];
                    if n < 4 {
                        let (a, b) = (n / 2, n % 2);
                        let c = a ^ b ^ u64::from(changed && (unit == 0) == reverse);
                        inputs.extend([((7, 0), a), ((5, 0), b), ((0, 0), c)]);
                        if unit == 1 && n == 0 {
                            inputs.push(((3, 1), 42));
                        }
                    }
                    copies.observe(
                        0,
                        &Rc::new(Conditional {
                            unit,
                            inputs,
                            unresolved: false,
                            label: "build".into(),
                        }),
                    );
                }
            }
            assert_eq!(copies.conflict().is_some(), changed);
        }
    }
}
