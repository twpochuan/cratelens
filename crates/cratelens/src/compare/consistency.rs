use super::input::{self, Input, Key};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

// The report records an exclusion code without the selected target cfg.
// Reject impossible exclusions without trying to reconstruct that cfg.
fn can_exclude(rule: &Value, target: &str) -> bool {
    use crate::judge::{same_os_family, target_family};
    let settings = &rule["settings"];
    let field = match rule["kind"].as_str() {
        Some("forbid") => "to",
        Some("gateway") => "targets",
        Some("public_api_forbid") => "forbid_types",
        Some("construct") => return settings["type"].as_str().and_then(target_family).is_some(),
        _ => return false,
    };
    let Some(patterns) = settings[field].as_array() else {
        return false;
    };
    // A fully excluded rule also covers stale grants for former targets.
    let mut all = !patterns.is_empty();
    for pattern in patterns {
        let Some(p) = pattern.as_str() else {
            return false;
        };
        if target_family(p).is_none() {
            all = false;
        } else if same_os_family(p, target) {
            return true;
        }
    }
    all
}

// A concrete declaration can cover several named builds. Each effective
// row must be backed by exactly one declaration, even if it is inactive.
fn declarations(input: &mut Input) -> Result<(), String> {
    let Some(snapshot) = &input.snapshot else {
        return Ok(());
    };
    for ((rule, name, key), (status, _)) in &input.unavailable {
        if status == "not-applicable-on-host"
            && !input
                .rules
                .get(rule)
                .is_some_and(|r| can_exclude(r, &key.target))
        {
            return Err(format!(
                "no matching platform selector for {rule} in {name}"
            ));
        }
    }
    let mut selected = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (name, run) in &input.evidence {
        selected.entry(name).or_default().insert(name);
        if let Some(alias) = run["signature"].as_str() {
            selected.entry(alias).or_default().insert(name);
        }
    }
    let mut remaining: BTreeMap<_, _> = input
        .counts
        .iter()
        .filter(|(_, row)| row.1 > 0)
        .map(|(id, row)| (id, row.1))
        .chain(input.unavailable.iter().map(|(id, row)| (id, row.1)))
        .collect();
    for w in snapshot["waivers"]
        .as_array()
        .expect("validated waiver list")
    {
        let rule = w["rule"].as_str().ok_or("missing waiver rule")?;
        let scenario = w["scenario"].as_str().ok_or("missing waiver scenario")?;
        let key: Key =
            serde_json::from_value(w["key"].clone()).map_err(|_| "invalid waiver key")?;
        if input.rust_evidence.is_some()
            && crate::report::unproven(&key.kind, &key.source, &key.target)
        {
            return Err("unverified Rust identity cannot carry a waiver".into());
        }
        let count = w["count"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("invalid waiver limit")?;
        let id = json!([rule, scenario, key]).to_string();
        if input.declared_waivers.insert(id, w.clone()).is_some() {
            return Err("duplicate waiver declaration".into());
        }
        if let Some(names) = selected.get(scenario) {
            for &name in names {
                let id = (rule.to_owned(), name.to_owned(), key.clone());
                // A failed analysis may stop before applying any allowances.
                if input.evidence[name]["direct_complete"] != true
                    && !input.counts.contains_key(&id)
                    && !input.unavailable.contains_key(&id)
                {
                    continue;
                }
                if remaining.remove(&id) != Some(count) {
                    return Err(format!(
                        "missing, duplicate or inconsistent waiver for {rule} in {name}"
                    ));
                }
            }
        } else if let Some(n) = remaining.remove(&(rule.to_owned(), scenario.to_owned(), key))
            && n != count
        {
            return Err(format!(
                "inconsistent outside waiver for {rule} in {scenario}"
            ));
        }
    }
    if let Some(((rule, name, _), _)) = remaining.first_key_value() {
        return Err(format!(
            "allowance without a declaration for {rule} in {name}"
        ));
    }
    Ok(())
}

// Every open site belongs to at least one visible component. Overlap
// between components makes the sum an upper bound, not a union count.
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
        if !matches!(f["severity"].as_str(), Some("error" | "warning")) {
            return Err("invalid finding severity".into());
        }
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
        let mut component = BTreeMap::new();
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
            let id = (rule.into(), name.into(), key);
            let &(observed, _, pending) =
                input.counts.get(&id).ok_or("missing count for finding")?;
            let n = if kind == "cycle" {
                let n = edge["count"]
                    .as_u64()
                    .filter(|n| *n > 0 && *n <= observed)
                    .ok_or("cycle edge contradicts its count")?;
                let direction = (edge["source"].as_str(), edge["target"].as_str());
                if component.insert(direction, n).is_some() {
                    return Err("duplicate edge in cycle component".into());
                }
                n
            } else {
                1
            };
            open |= pending > 0;
            let total = seen.entry(id).or_insert(0u64);
            *total = total.saturating_add(n);
        }
        if kind == "cycle" {
            let hops = f["hops"]
                .as_array()
                .filter(|v| !v.is_empty())
                .ok_or("missing cycle hops")?;
            let mut previous = &hops[hops.len() - 1]["target"];
            for hop in hops {
                if hop["source"] != *previous {
                    return Err("cycle hops do not form a closed path".into());
                }
                previous = &hop["target"];
                let direction = (hop["source"].as_str(), hop["target"].as_str());
                if component
                    .get(&direction)
                    .is_none_or(|&n| hop["count"].as_u64() != Some(n))
                {
                    return Err("cycle hop disagrees with its edge".into());
                }
            }
        }
        if !open {
            return Err("finding has no open count".into());
        }
    }
    for (id, &(observed, _, pending)) in &input.counts {
        if !complete(&id.1) {
            continue;
        }
        if observed > 0 && !input.rules.contains_key(&id.0) {
            return Err("observed count for an unknown rule".into());
        }
        if pending > 0 {
            let n = seen.get(id).copied().unwrap_or_default();
            if n < pending || (id.2.kind != "cycle" && n != pending) {
                return Err("open count contradicts report findings".into());
            }
        }
    }
    Ok(())
}

// Health findings omit the original kind. Preserve their multiplicity
// when two different allowances have the same remaining display fields.
fn check_health(value: &Value, scenario: Option<&str>) -> Result<(), String> {
    let mut expected = Vec::new();
    let mut actual = Vec::new();
    for row in value["waiver_counts"].as_array().expect("validated counts") {
        if row["status"] == "unused_allow" {
            let key = &row["key"];
            expected.push((
                row["rule"].as_str(),
                row["scenario"].as_str(),
                key["source"].as_str(),
                key["target"].as_str(),
                key["origin"].as_str(),
            ));
        }
    }
    for f in value["findings"].as_array().expect("validated findings") {
        if f["kind"] == "unused_allow" {
            actual.push((
                f["rule"].as_str(),
                f["scenario"].as_str().or(scenario),
                f["source"].as_str(),
                f["target"].as_str(),
                f["origin"].as_str(),
            ));
        }
    }
    expected.sort_unstable();
    actual.sort_unstable();
    if expected != actual {
        return Err("unused allowances disagree with their findings".into());
    }
    Ok(())
}

pub(super) fn read(value: &Value) -> Result<Input, String> {
    let mut input = input::parse(value)?;
    if value["schema_version"] == 2 {
        let scenario = value["scenarios"]
            .as_object()
            .filter(|s| s.is_empty())
            .and_then(|_| value["execution"]["scenario"].as_str());
        declarations(&mut input)?;
        check_counts(&input, scenario)?;
        check_health(value, scenario)?;
    }
    Ok(input)
}
