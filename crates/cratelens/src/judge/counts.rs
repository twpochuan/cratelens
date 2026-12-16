use crate::conditional as tag;
use crate::report::{EvidenceKey, Finding, Location};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

// These inputs are derived locally from the driver's observations.
pub(crate) const FORWARDED_PATH: u8 = 3;
pub(crate) const RESOLVED_SUBSTITUTION: u8 = 6;

// Store only observations that can disprove a match. The ordinal is
// private to one Cargo scan and never participates in an allowance.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Conditional {
    pub unit: usize,
    pub label: Rc<str>,
    pub unresolved: bool,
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
    // Only tags with at most one path per copy can anchor every other input.
    let scalar = |kind| {
        matches!(
            kind,
            tag::EMITTED_CFG
                | tag::PROJECTION
                | tag::NESTED_EXPANSION
                | tag::PREDICATE
                | tag::NESTED_PREDICATE
                | RESOLVED_SUBSTITUTION
                | tag::SIBLING_POSITION
                | tag::SELECTED_BRANCH
                | tag::BRANCH_PATH
        )
    };
    let mut present = BTreeMap::new();
    let mut pair_paths = true;
    for (unit, copies) in units {
        for (i, copy) in copies.iter().enumerate() {
            let (mut branches, mut paths) = (0, 0);
            for &(key, _) in &copy.inputs {
                if !common.contains(&key) {
                    present.entry(key).or_insert_with(Vec::new).push((*unit, i));
                    branches += usize::from(key.0 == tag::ORDINARY_BRANCH);
                    paths += usize::from(key.0 == FORWARDED_PATH);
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
        if key.0 == tag::ORDINARY_BRANCH && seen.windows(2).any(|w| w[0].0 != w[1].0) {
            comparable.insert(key);
        }
        let id = groups.len();
        columns.insert(key, *groups.entry(seen).or_insert(id));
    }
    let complete_branches = groups.len();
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
                .filter(|(key, _)| {
                    (scalar(key.0) || key.0 == tag::ORDINARY_BRANCH) && columns.contains_key(key)
                })
                .copied()
                .partition(|(key, _)| key.0 == tag::ORDINARY_BRANCH);
            for &(key, value) in &copy.inputs {
                let Some(&group) = columns.get(&key) else {
                    continue;
                };
                row.entry(group).or_insert_with(Vec::new).push((key, value));
                let peers = if scalar(key.0) || (key.0 == FORWARDED_PATH && pair_paths) {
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
                    row.insert(complete_branches, branches);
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

#[cfg(test)]
mod tests;
