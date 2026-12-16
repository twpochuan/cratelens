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
    // (4, 5), resolved substitution (6) and repeated block position (7).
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
        let mut guards = BTreeMap::<_, Counts>::new();
        for copies in self.units.values() {
            let mut local = BTreeMap::<_, BTreeMap<_, usize>>::new();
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
        guards
            .values()
            .any(Counts::conflict)
            .then_some("incompatible conditional macro evidence")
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
struct Counts {
    maxima: BTreeMap<u64, usize>,
    largest: usize,
}

impl Counts {
    fn observe(&mut self, values: BTreeMap<u64, usize>) {
        self.largest = self.largest.max(values.values().sum());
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
