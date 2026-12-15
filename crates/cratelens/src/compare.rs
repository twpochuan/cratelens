mod input;
mod render;
pub(crate) use render::markdown;

use input::{Identity, Input, Key};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn changed<T: Ord + Clone, V: PartialEq>(a: &BTreeMap<T, V>, b: &BTreeMap<T, V>) -> Vec<T> {
    a.keys()
        .chain(b.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|k| a.get(k) != b.get(k))
        .cloned()
        .collect()
}

fn maps(a: &BTreeMap<String, Value>, b: &BTreeMap<String, Value>) -> Vec<Value> {
    changed(a, b)
        .into_iter()
        .map(|id| {
            let change = match (a.contains_key(&id), b.contains_key(&id)) {
                (true, true) => "modified",
                (true, false) => "removed",
                _ => "added",
            };
            json!({"id":id, "before":a.get(&id), "after":b.get(&id), "change":change})
        })
        .collect()
}

fn coverage_retained(a: &Input, b: &Input, scenario: &str) -> bool {
    let (Some(old), Some(new)) = (a.evidence.get(scenario), b.evidence.get(scenario)) else {
        return false;
    };
    ["configuration", "compiler", "exclusions"]
        .iter()
        .all(|k| old[k] == new[k])
        && old["unit_cfg"].as_object().is_some_and(|cfg| {
            !cfg.is_empty()
                && cfg
                    .iter()
                    .all(|(unit, settings)| new["unit_cfg"].get(unit) == Some(settings))
        })
        && old["files"]
            .as_object()
            .is_some_and(|files| files.keys().all(|file| new["files"].get(file).is_some()))
        && old["direct_complete"] == true
        && new["direct_complete"] == true
        && old["units"]
            .as_array()
            .unwrap()
            .iter()
            .all(|unit| new["units"].as_array().unwrap().contains(unit))
}

fn snap(i: &Input, field: &str) -> Value {
    i.snapshot
        .as_ref()
        .map(|s| s[field].clone())
        .unwrap_or(Value::Null)
}
// Absence is established over the union of all required builds. A direct
// reference in a successful build remains observable if a sibling fails.
fn usage(i: &Input, rule: &str) -> bool {
    i.rules
        .get(rule)
        .is_some_and(|r| r["kind"] == "unreferenced")
}

fn unavailable<'a>(i: &'a Input, id: &Identity) -> Option<&'a str> {
    if i.policy_known && !i.rules.contains_key(&id.0) {
        return Some("rule-absent");
    }
    i.unavailable.get(id).map(|(status, _)| status.as_str())
}

fn complete(i: &Input, id: &Identity) -> bool {
    let (rule, scenario, _) = id;
    if !i.policy_known || unavailable(i, id).is_some() {
        return false;
    }
    let Some(run) = i.evidence.get(scenario) else {
        return false;
    };
    if !usage(i, rule) {
        return run["direct_complete"] == true;
    }
    run["complete"] == true
        && i.snapshot
            .as_ref()
            .and_then(|s| s["scenarios"].as_object())
            .is_some_and(|required| {
                required
                    .keys()
                    .all(|s| i.evidence.get(s).is_some_and(|r| r["complete"] == true))
            })
}

// A declaration can survive a failed build, or apply only on another host.
// Its allowance is still known even when its use cannot be measured.
fn count(i: &Input, id: &Identity) -> ((u64, u64, u64), bool) {
    if let Some(n) = i.counts.get(id) {
        return (*n, true);
    }
    if let Some((_, allowed)) = i.unavailable.get(id) {
        return ((0, *allowed, 0), true);
    }
    let allowance = i.declared(id);
    ((0, allowance.unwrap_or_default(), 0), allowance.is_some())
}

fn retained(a: &Input, b: &Input, rule: &str, scenario: &str) -> bool {
    if usage(a, rule) || usage(b, rule) {
        return a.evidence.keys().eq(b.evidence.keys())
            && a.evidence
                .keys()
                .all(|name| coverage_retained(a, b, name) && coverage_retained(b, a, name));
    }
    coverage_retained(a, b, scenario)
}

fn witness(i: &Input, id: &Identity) -> Option<Value> {
    // Standalone findings inherit their scenario from the execution.
    // Never borrow a matching path from another build.
    if i.counts.get(id)?.0 == 0 {
        return None;
    }
    let (rule, scenario, key) = id;
    i.findings.iter().enumerate().find_map(|(index, f)| {
        if f["rule"] != rule.as_str()
            || f["scenario"].as_str().is_some_and(|s| s != scenario)
            || f["kind"] != key.kind
            || f["origin"] != key.origin
        {
            return None;
        }
        let matches = |e: &Value| e["source"] == key.source && e["target"] == key.target;
        let Some(edges) = f["edges"].as_array() else {
            return matches(f).then(|| f.clone());
        };
        // Repeating the full component or even its path once per key
        // makes a ring quadratic. Point back to the original finding.
        let edge = edges.iter().find(|e| matches(e))?;
        let mut example: Value = f
            .as_object()?
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "edges" | "hops" | "source" | "target"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        example["finding_index"] = json!(index);
        example["hops"] = json!([]);
        example["hop_count"] = json!(f["hops"].as_array().map_or(0, Vec::len));
        example["source"] = edge["source"].clone();
        example["target"] = edge["target"].clone();
        example["edges"] = json!([edge]);
        example["location"] = edge["location"].clone();
        Some(example)
    })
}

// Count ordinary open sites exactly. A cycle witness can include closed
// edges or overlap another witness, so verify its keys without summing it.
// A configuration error can stop the producer before waiver application.
fn check_counts(input: &Input, scenario: Option<&str>) -> Result<(), String> {
    let complete = |name: &str| {
        input
            .evidence
            .get(name)
            .is_some_and(|r| r["direct_complete"] == true)
    };
    let mut seen = BTreeMap::new();
    for f in &input.findings {
        let name = f["scenario"]
            .as_str()
            .or(scenario)
            .ok_or("missing finding scenario")?;
        if scenario
            .is_some_and(|s| s != name || (!f["scenario"].is_null() && !f["scenario"].is_string()))
        {
            return Err("finding contradicts its execution scenario".into());
        }
        let kind = f["kind"].as_str().ok_or("missing finding kind")?;
        if matches!(kind, "rule_target_absent" | "vacuous_rule" | "unused_allow") {
            continue;
        }
        if !complete(name) {
            continue;
        }
        let rule = f["rule"].as_str().ok_or("missing finding rule")?;
        let origin = f["origin"].as_str().ok_or("missing finding origin")?;
        let edges = if kind == "cycle" {
            f["edges"]
                .as_array()
                .filter(|v| !v.is_empty())
                .ok_or("missing cycle edges")?
                .as_slice()
        } else {
            std::slice::from_ref(f)
        };
        let mut open = false;
        let mut component = BTreeSet::new();
        for edge in edges {
            let key = Key {
                source: edge["source"]
                    .as_str()
                    .ok_or("missing finding source")?
                    .into(),
                target: edge["target"]
                    .as_str()
                    .ok_or("missing finding target")?
                    .into(),
                kind: kind.into(),
                origin: origin.into(),
            };
            if kind == "cycle" && !component.insert(key.clone()) {
                return Err("duplicate edge in cycle component".into());
            }
            let id = (rule.into(), name.into(), key);
            let &(observed, _, pending) =
                input.counts.get(&id).ok_or("missing count for finding")?;
            if kind == "cycle"
                && edge["count"]
                    .as_u64()
                    .is_none_or(|n| n == 0 || n > observed)
            {
                return Err("cycle edge contradicts its count".into());
            }
            open |= pending > 0;
            *seen.entry(id).or_insert(0u64) += 1;
        }
        if !open {
            return Err("finding has no open count".into());
        }
    }
    for (id, &(observed, allowed, pending)) in &input.counts {
        if !complete(&id.1) {
            continue;
        }
        if observed > 0 && !input.rules.contains_key(&id.0) {
            return Err("observed count for an unknown rule".into());
        }
        if input.snapshot.is_some() && input.declared(id).is_some_and(|n| n != allowed) {
            return Err("allowance contradicts the policy snapshot".into());
        }
        if pending > 0 {
            let n = seen.get(id).copied().unwrap_or_default();
            if n == 0 || (id.2.kind != "cycle" && n != pending) {
                return Err("open count contradicts report findings".into());
            }
        }
    }
    Ok(())
}

fn read(value: &Value) -> Result<Input, String> {
    let input = input::parse(value)?;
    if value["schema_version"] == 2 {
        let scenario = value["scenarios"]
            .as_object()
            .filter(|s| s.is_empty())
            .and_then(|_| value["execution"]["scenario"].as_str());
        check_counts(&input, scenario)?;
    }
    Ok(input)
}

pub(crate) fn changes(
    base: &Value,
    head: &Value,
    expected_base_sha: Option<&str>,
) -> Result<Value, String> {
    let a = read(base)?;
    let b = read(head)?;
    if let Some(expected) = expected_base_sha
        && (!matches!(expected.len(), 40 | 64)
            || !expected.bytes().all(|c| c.is_ascii_hexdigit())
            || a.sha.as_deref() != Some(expected))
    {
        return Err("base report does not match the required base SHA".into());
    }
    let mut evidence = Vec::new();
    let known = a.policy_known && b.policy_known;
    let mut rule_changes = if known {
        maps(&a.rules, &b.rules)
    } else {
        vec![]
    };
    rule_changes
        .retain(|r| r["change"] != "modified" || a.snapshot.is_some() && b.snapshot.is_some());
    let has_snapshots = a.snapshot.is_some() && b.snapshot.is_some();
    for id in changed(&a.counts, &b.counts) {
        let (rule, scenario, key) = &id;
        let (old, before_allowed_known) = count(&a, &id);
        let (new, after_allowed_known) = count(&b, &id);
        let before_complete = complete(&a, &id);
        let after_complete = complete(&b, &id);
        let class = if !known {
            "policy_unknown"
        } else if !a.rules.contains_key(rule) && b.rules.contains_key(rule) {
            "rule_added"
        } else if !b.rules.contains_key(rule) && a.rules.contains_key(rule) {
            "rule_removed"
        } else if has_snapshots
            && a.rules.contains_key(rule)
            && b.rules.contains_key(rule)
            && a.rules.get(rule) != b.rules.get(rule)
        {
            "rule_changed"
        } else if !before_complete || !after_complete {
            "coverage_changed"
        } else if new.0 == old.0 && new.2 < old.2 {
            "waived"
        } else if new.0 == old.0 && new.2 > old.2 {
            "allowance_reduced"
        } else if new.0 < old.0 && !has_snapshots {
            "legacy_policy_unknown"
        } else if new.0 < old.0 && !retained(&a, &b, rule, scenario) {
            "coverage_changed"
        } else if new.0 < old.0
            && (!rule_changes.is_empty()
                || snap(&a, "coverage") != snap(&b, "coverage")
                || snap(&a, "scenarios") != snap(&b, "scenarios"))
        {
            "policy_changed"
        } else if new.0 < old.0 {
            // A removed call and a call moved behind an inactive inline
            // condition can leave exactly the same compilation evidence.
            "evidence_changed"
        } else if new.2 > old.2 && old.2 == 0 {
            "new"
        } else if new.2 > old.2 {
            "increased"
        } else if new.1 > 0 && new.0 < new.1 {
            "unused_allow"
        } else {
            "count_changed"
        };
        let count =
            |(observed, allowed, open)| json!({"observed":observed,"allowed":allowed,"open":open});
        let example = witness(&b, &id)
            .map(|f| ("head", f))
            .or_else(|| witness(&a, &id).map(|f| ("base", f)));
        evidence.push(json!({"rule":rule,"scenario":scenario,"key":key,"change":class,"before":count(old),"after":count(new),
            "before_complete":before_complete,"after_complete":after_complete,
            "before_allowed_known":before_allowed_known,"after_allowed_known":after_allowed_known,
            "before_unavailable":unavailable(&a, &id),"after_unavailable":unavailable(&b, &id),
            "witness_side":example.as_ref().map(|(side, _)| side),"witness":example.map(|(_, f)| f)}));
    }
    let names = |v: Value| {
        v.as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let mut scope_changes = maps(&a.evidence, &b.evidence);
    for row in &mut scope_changes {
        // Source digests distinguish code edits, but ordinary edits do not change the build scope.
        for side in ["before", "after"] {
            if let Some(run) = row[side].as_object_mut()
                && let Some(files) = run.remove("files")
            {
                run.insert(
                    "files".into(),
                    json!(files.as_object().map(|v| v.keys().collect::<Vec<_>>())),
                );
            }
        }
    }
    scope_changes.retain(|row| row["before"] != row["after"]);
    Ok(
        json!({"base_sha":a.sha,"head_sha":b.sha,"base_verdict":a.verdict,"verdict":b.verdict,
        "base_analyzer_version":a.version,"analyzer_version":b.version,
        "initial_adoption":has_snapshots && a.rules.is_empty() && a.declared_waivers.is_empty()
            && a.verdict == "OBSERVED" && !a.gating && b.gating && matches!(b.verdict.as_str(),"PASS"|"VIOLATION"),"policy_history_complete":has_snapshots,
        "rules":rule_changes,"waivers":if a.waivers_known && b.waivers_known { maps(&a.declared_waivers,&b.declared_waivers) } else { vec![] },
        "base_configuration_errors":base["configuration_errors"],"base_gaps":base["coverage"]["gaps"],
        "configuration_errors":head["configuration_errors"],"gaps":head["coverage"]["gaps"],
        "scenarios":if has_snapshots { maps(&names(snap(&a,"scenarios")),&names(snap(&b,"scenarios"))) } else { vec![] },
        "coverage_policy":if has_snapshots { json!({"before":snap(&a,"coverage"),"after":snap(&b,"coverage")}) } else {Value::Null},
        "scope":scope_changes,"counts":evidence,
        "health":b.findings.iter().filter(|f| matches!(f["kind"].as_str(),Some("unused_allow"|"vacuous_rule"|"rule_target_absent"))).collect::<Vec<_>>() }),
    )
}
