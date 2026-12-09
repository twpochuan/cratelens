mod input;
mod render;
pub(crate) use render::markdown;

use input::{Identity, Input};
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
        && old["complete"] == true
        && new["complete"] == true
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
fn witness<'a>(i: &'a Input, (rule, scenario, key): &Identity) -> Option<&'a Value> {
    i.findings.iter().find(|f| {
        f["rule"] == rule.as_str()
            && f.get("scenario")
                .and_then(Value::as_str)
                .is_none_or(|s| s == scenario)
            && f["kind"] == key.kind
            && ((f["source"] == key.source
                && f["target"] == key.target
                && f["origin"] == key.origin)
                || f["edges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|e| e["source"] == key.source && e["target"] == key.target))
    })
}

pub(crate) fn changes(
    base: &Value,
    head: &Value,
    expected_base_sha: Option<&str>,
) -> Result<Value, String> {
    let a = input::parse(base)?;
    let b = input::parse(head)?;
    if let Some(expected) = expected_base_sha
        && (!matches!(expected.len(), 40 | 64)
            || !expected.bytes().all(|c| c.is_ascii_hexdigit())
            || a.sha.as_deref() != Some(expected))
    {
        return Err("base report does not match the required base SHA".into());
    }
    let mut evidence = Vec::new();
    let mut rule_changes = maps(&a.rules, &b.rules);
    rule_changes
        .retain(|r| r["change"] != "modified" || a.snapshot.is_some() && b.snapshot.is_some());
    let has_snapshots = a.snapshot.is_some() && b.snapshot.is_some();
    for id in changed(&a.counts, &b.counts) {
        let (rule, scenario, key) = &id;
        let old = a.counts.get(&id).copied().unwrap_or_default();
        let new = b.counts.get(&id).copied().unwrap_or_default();
        let class = if b.verdict == "CONFIG_ERROR" {
            "policy_unknown"
        } else if !b.rules.contains_key(rule) && a.rules.contains_key(rule) {
            "rule_removed"
        } else if has_snapshots
            && a.rules.contains_key(rule)
            && b.rules.contains_key(rule)
            && a.rules.get(rule) != b.rules.get(rule)
        {
            "rule_changed"
        } else if new.0 == old.0 && new.2 < old.2 {
            "waived"
        } else if new.0 == old.0 && new.2 > old.2 {
            "allowance_reduced"
        } else if new.0 < old.0 && !has_snapshots {
            "legacy_policy_unknown"
        } else if new.0 < old.0 && !coverage_retained(&a, &b, scenario) {
            "coverage_changed"
        } else if new.0 < old.0
            && (!rule_changes.is_empty()
                || snap(&a, "coverage") != snap(&b, "coverage")
                || snap(&a, "scenarios") != snap(&b, "scenarios"))
        {
            "policy_changed"
        } else if new.0 < old.0 && a.evidence[scenario]["files"] == b.evidence[scenario]["files"] {
            "evidence_changed"
        } else if new.0 < old.0 {
            "code_fix"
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
        evidence.push(json!({"rule":rule,"scenario":scenario,"key":key,"change":class,"before":count(old),"after":count(new),
            "witness":witness(&b,&id).or_else(||witness(&a,&id))}));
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
        "initial_adoption":a.verdict == "OBSERVED" && !a.gating && b.gating,"policy_history_complete":has_snapshots,
        "rules":rule_changes,"waivers":maps(&a.declared_waivers,&b.declared_waivers),
        "scenarios":if has_snapshots { maps(&names(snap(&a,"scenarios")),&names(snap(&b,"scenarios"))) } else { vec![] },
        "coverage_policy":if has_snapshots { json!({"before":snap(&a,"coverage"),"after":snap(&b,"coverage")}) } else {Value::Null},
        "scope":scope_changes,"counts":evidence,
        "health":b.findings.iter().filter(|f| matches!(f["kind"].as_str(),Some("unused_allow"|"vacuous_rule"|"rule_target_absent"))).collect::<Vec<_>>() }),
    )
}
