use crate::report::{EvidenceKey, Finding, Severity, WaiverCount};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Waiver {
    pub rule: String,
    pub scenario: String,
    pub key: EvidenceKey,
    pub count: usize,
}

pub(crate) struct WaiverResult {
    pub findings: Vec<Finding>,
    pub counts: Vec<WaiverCount>,
}

pub(crate) fn validate(waivers: &[Waiver]) -> Result<(), String> {
    let mut keys = BTreeSet::new();
    for w in waivers {
        if crate::report::unproven(&w.key.kind, &w.key.source, &w.key.target) {
            return Err(format!(
                "{}: this Rust owner cannot be verified or waived",
                w.rule
            ));
        }
        if w.count == 0
            || [
                &w.rule,
                &w.scenario,
                &w.key.source,
                &w.key.target,
                &w.key.kind,
                &w.key.origin,
            ]
            .iter()
            .any(|v| v.trim().is_empty())
        {
            return Err(
                "waivers require a rule, scenario, complete evidence key and positive count".into(),
            );
        }
        if !keys.insert((&w.rule, &w.scenario, &w.key)) {
            return Err(format!("duplicate waiver for {} in {}", w.rule, w.scenario));
        }
    }
    Ok(())
}

/// Give a Stage 1 allowance for this concrete Cargo configuration its selected name.
pub(crate) fn in_scenario(
    waivers: &[Waiver],
    name: &str,
    signature: &str,
) -> Result<Vec<Waiver>, String> {
    let mut applicable = waivers.to_vec();
    for w in &mut applicable {
        if w.scenario == signature {
            w.scenario = name.to_owned();
        }
    }
    validate(&applicable)?;
    Ok(applicable)
}

fn key(f: &Finding, source: &str, target: &str) -> EvidenceKey {
    EvidenceKey {
        source: source.into(),
        target: target.into(),
        kind: f.kind.clone(),
        origin: f.origin.clone(),
    }
}
type Counts = BTreeMap<(String, EvidenceKey), usize>;

fn occurrences(f: &Finding) -> Vec<(EvidenceKey, usize)> {
    if f.edges.is_empty() {
        vec![(key(f, &f.source, &f.target), 1)]
    } else {
        f.edges
            .iter()
            .map(|e| {
                (
                    key(f, &e.source, &e.target),
                    e.sites.last().expect("ranked cycle edge").0,
                )
            })
            .collect()
    }
}
fn waivable(finding: &Finding) -> bool {
    matches!(finding.severity, Severity::Error | Severity::Warning)
        && !matches!(
            finding.kind.as_str(),
            "unused_allow" | "rule_target_absent" | "vacuous_rule"
        )
}

fn observed(findings: &[Finding]) -> Counts {
    let mut counts = Counts::new();
    for f in findings.iter().filter(|f| waivable(f)) {
        for (k, n) in occurrences(f) {
            let total = counts.entry((f.rule.clone(), k)).or_default();
            // Cycle witnesses can overlap. Their ranks share a single
            // contiguous range, so its maximum counts the union exactly.
            if f.edges.is_empty() {
                *total += n;
            } else {
                *total = (*total).max(n);
            }
        }
    }
    counts
}
pub(crate) fn draft(findings: &[Finding], scenario: &str) -> Vec<Waiver> {
    observed(findings)
        .into_iter()
        .map(|((rule, key), count)| Waiver {
            rule,
            scenario: scenario.into(),
            key,
            count,
        })
        .collect()
}

pub(crate) type ExcludedTargets = BTreeMap<String, BTreeSet<String>>;

pub(crate) fn apply(
    waivers: &[Waiver],
    scenario: &str,
    complete: impl Fn(&str) -> bool,
    strict: bool,
    excluded: &ExcludedTargets,
    mut findings: Vec<Finding>,
) -> WaiverResult {
    let seen = observed(&findings);
    let mut counts = Vec::new();
    let mut remaining = Counts::new();
    let mut health = Vec::new();
    for w in waivers {
        let id = (w.rule.clone(), w.key.clone());
        let unavailable = !seen.contains_key(&id)
            && excluded.get(&w.rule).is_some_and(|targets| {
                targets.contains("**")
                    || targets
                        .iter()
                        .any(|p| crate::judge::same_os_family(p, &w.key.target))
            });
        let applicable = w.scenario == scenario && !unavailable;
        let n = if applicable {
            seen.get(&id).copied().unwrap_or_default()
        } else {
            0
        };
        let status = if w.scenario != scenario {
            "outside-scenario"
        } else if !applicable {
            "not-applicable-on-host"
        } else if !complete(&w.rule) && n < w.count {
            "incomplete"
        } else if n < w.count {
            "unused_allow"
        } else {
            "active"
        };
        if applicable {
            remaining.insert(id, w.count);
        }
        counts.push(WaiverCount {
            rule: w.rule.clone(),
            scenario: w.scenario.clone(),
            key: w.key.clone(),
            observed: n,
            allowed: w.count,
            open: n.saturating_sub(w.count),
            status,
        });
        if status == "unused_allow" {
            health.push(Finding {
                rule: w.rule.clone(),
                source: w.key.source.clone(),
                target: w.key.target.clone(),
                kind: "unused_allow".into(),
                origin: w.key.origin.clone(),
                reason: format!(
                    "allowance {} can be reduced to {n} for {} in {scenario}",
                    w.count, w.key.kind
                ),
                severity: if strict {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                ..Default::default()
            });
        }
    }
    for ((rule, key), &n) in &seen {
        if !remaining.contains_key(&(rule.clone(), key.clone())) {
            counts.push(WaiverCount {
                rule: rule.clone(),
                scenario: scenario.into(),
                key: key.clone(),
                observed: n,
                allowed: 0,
                open: n,
                status: "open",
            });
        }
    }
    // In stable display order a moved site retains the same key and each additional
    // occurrence consumes one more allowance. A cycle remains visible if any edge is open.
    findings.sort();
    findings.retain_mut(|f| {
        if !waivable(f) {
            return true;
        }
        if f.edges.is_empty() {
            let id = (f.rule.clone(), key(f, &f.source, &f.target));
            let balance = remaining.entry(id).or_default();
            let open = *balance == 0;
            *balance = balance.saturating_sub(1);
            return open;
        }
        // The shortest cycle is context. Point the finding at a real
        // uncovered site, even when it lies outside that shortest path.
        let mut first = None;
        let keys = occurrences(f);
        for (edge, (k, _)) in f.edges.iter_mut().zip(keys) {
            let allowed = remaining
                .get(&(f.rule.clone(), k))
                .copied()
                .unwrap_or_default();
            if let Some((_, site)) = edge.sites.iter().find(|(rank, _)| *rank > allowed) {
                edge.location = site.clone();
                if first.is_none() || f.location.as_ref() == Some(site) {
                    first = Some(&*edge);
                }
            }
        }
        let Some(edge) = first else {
            return false;
        };
        f.location = Some(edge.location.clone());
        if !f
            .hops
            .iter()
            .any(|h| h.source == edge.source && h.target == edge.target)
        {
            let mut location = edge.location.clone();
            location.message = format!(
                "Unwaived edge {} -> {}",
                edge.paths.source, edge.paths.target
            );
            f.related.push(location);
        }
        true
    });
    findings.extend(health);
    findings.sort();
    counts.sort_by(|a, b| (&a.rule, &a.scenario, &a.key).cmp(&(&b.rule, &b.scenario, &b.key)));
    WaiverResult { findings, counts }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Hop, Location};

    fn line(n: usize) -> Location {
        Location {
            file: "src/lib.rs".into(),
            line: n,
            column: 1,
            message: String::new(),
        }
    }
    fn hit(target: &str, n: usize) -> Finding {
        Finding {
            rule: "boundary".into(),
            source: "app::read".into(),
            target: target.into(),
            kind: "call".into(),
            origin: "source".into(),
            location: Some(line(n)),
            severity: Severity::Error,
            ..Default::default()
        }
    }
    #[test]
    fn moved_lines_clone_and_new_identity_have_independent_counts() {
        let w = draft(&[hit("store::open", 2)], "dev");
        let incoming = vec![
            hit("store::open", 40),
            hit("store::open", 42),
            hit("store::close", 44),
        ];
        let r = apply(
            &w,
            "dev",
            |_| true,
            false,
            &ExcludedTargets::new(),
            incoming,
        );
        assert_eq!(r.findings.len(), 2);
        assert!(
            r.counts
                .iter()
                .any(|k| k.key.target == "store::open"
                    && (k.observed, k.allowed, k.open) == (2, 1, 1))
        );
        assert!(
            r.counts
                .iter()
                .any(|k| k.key.target == "store::close" && k.open == 1)
        );
    }
    #[test]
    fn unknowns_and_platform_exclusions_never_retire_debt() {
        let w = draft(&[hit("store::open", 2)], "dev");
        for (complete, scenario, absent, status) in [
            (false, "dev", false, "incomplete"),
            (true, "release", false, "outside-scenario"),
            (true, "dev", true, "not-applicable-on-host"),
        ] {
            let ignored = if absent {
                ExcludedTargets::from([("boundary".into(), BTreeSet::from(["**".into()]))])
            } else {
                ExcludedTargets::new()
            };
            let r = apply(&w, scenario, |_| complete, true, &ignored, vec![]);
            assert!(r.findings.is_empty());
            assert_eq!(r.counts[0].status, status);
        }
        for (strict, severity) in [(false, Severity::Warning), (true, Severity::Error)] {
            let r = apply(&w, "dev", |_| true, strict, &ExcludedTargets::new(), vec![]);
            assert_eq!(
                (&r.findings[0].kind[..], &r.findings[0].severity),
                ("unused_allow", &severity)
            );
        }
    }
    #[test]
    fn cycle_waivers_follow_edges_and_multiplicity_independently_of_witness() {
        let edge = |s: &str, t: &str, n: usize| Hop {
            paths: crate::report::Paths {
                source: s.into(),
                target: t.into(),
                origin: "source".into(),
            },
            source: format!("owner::{s}"),
            target: format!("owner::{t}"),
            location: line(2),
            count: n,
            sites: vec![(n, line(2))],
        };
        let mut f = hit("shown cycle", 2);
        f.kind = "cycle".into();
        f.edges = vec![
            edge("a", "b", 1),
            edge("b", "a", 1),
            edge("a", "c", 1),
            edge("c", "a", 1),
        ];
        f.hops = f.edges[..2].to_vec();
        let w = draft(&[f.clone()], "dev");
        f.hops = f.edges[2..].to_vec();
        assert!(
            apply(
                &w,
                "dev",
                |_| true,
                false,
                &ExcludedTargets::new(),
                vec![f.clone()]
            )
            .findings
            .is_empty()
        );
        f.edges[0].count = 2;
        f.edges[0].sites.push((2, line(3)));
        let r = apply(&w, "dev", |_| true, false, &ExcludedTargets::new(), vec![f]);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.counts.iter().map(|k| k.open).sum::<usize>(), 1);
        assert_eq!(r.findings[0].location, Some(line(3)));
        assert_eq!(r.findings[0].related[0].message, "Unwaived edge a -> b");
    }

    #[test]
    fn overlapping_cycle_witnesses_share_a_single_site_budget() {
        // The first witness has x,y and the second has y,z in source order.
        let witness = |n| Finding {
            kind: "cycle".into(),
            edges: vec![Hop {
                paths: Default::default(),
                source: "a".into(),
                target: "b".into(),
                location: line(n - 1),
                count: 2,
                sites: vec![(n - 1, line(n - 1)), (n, line(n))],
            }],
            ..hit("cycle", n - 1)
        };
        for input in [vec![witness(2), witness(3)], vec![witness(3), witness(2)]] {
            let mut proposal = draft(&input, "dev");
            assert_eq!(proposal.len(), 1);
            assert_eq!(proposal[0].count, 3);
            for (budget, expected) in [(0, 2), (1, 2), (2, 1), (3, 0), (4, 0)] {
                proposal[0].count = budget;
                let result = apply(
                    if budget == 0 { &[] } else { &proposal },
                    "dev",
                    |_| true,
                    true,
                    &ExcludedTargets::new(),
                    input.clone(),
                );
                let count = &result.counts[0];
                assert_eq!(
                    (count.observed, count.allowed, count.open),
                    (3, budget, 3usize.saturating_sub(budget))
                );
                assert_eq!(
                    result.findings.iter().filter(|f| f.kind == "cycle").count(),
                    expected
                );
                if budget == 2 {
                    assert_eq!(result.findings[0].location, Some(line(3)));
                }
                if budget == 4 {
                    assert_eq!(result.findings[0].kind, "unused_allow");
                    assert_eq!(result.findings[0].severity, Severity::Error);
                }
            }
        }
    }
}
