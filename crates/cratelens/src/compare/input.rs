use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, serde::Serialize, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Key {
    pub source: String,
    pub target: String,
    pub kind: String,
    pub origin: String,
}
#[derive(Deserialize)]
struct Count {
    rule: String,
    scenario: String,
    key: Key,
    observed: u64,
    allowed: u64,
    open: u64,
    status: String,
}
#[derive(Deserialize)]
struct Execution {
    checked_sha: Option<String>,
    scenario: Option<String>,
    #[serde(default)]
    usage_roots: Value,
    configuration: Value,
    compiler: Value,
    units: BTreeSet<String>,
    #[serde(default)]
    unit_cfg: BTreeMap<String, String>,
    #[serde(default)]
    inputs: Vec<Source>,
}
#[derive(Deserialize)]
struct Source {
    file: String,
    sha256: String,
}
#[derive(Deserialize)]
struct Coverage {
    #[serde(default)]
    usage_only_gap: bool,
    gaps: Vec<Value>,
    exclusions: Vec<Value>,
}
#[derive(Deserialize)]
struct Run {
    execution: Execution,
    coverage: Coverage,
    configuration_errors: Vec<String>,
    verdict: String,
    exit_code: u8,
}
#[derive(Deserialize)]
struct Document {
    schema_version: u32,
    analyzer_version: Option<String>,
    gating: bool,
    rule_ids: BTreeSet<String>,
    waiver_counts: Vec<Count>,
    findings: Vec<Value>,
    #[serde(flatten)]
    overall: Run,
    #[serde(default)]
    scenarios: BTreeMap<String, Run>,
    policy_snapshot: Option<Value>,
}
pub(super) type Identity = (String, String, Key);
pub(super) struct Input {
    pub sha: Option<String>,
    pub version: Option<String>,
    pub verdict: String,
    pub rules: BTreeMap<String, Value>,
    pub snapshot: Option<Value>,
    pub policy_known: bool,
    pub waivers_known: bool,
    pub unavailable: BTreeMap<Identity, (String, u64)>,
    pub counts: BTreeMap<Identity, (u64, u64, u64)>,
    pub evidence: BTreeMap<String, Value>,
    pub findings: Vec<Value>,
    pub gating: bool,
    pub declared_waivers: BTreeMap<String, Value>,
}

impl Input {
    pub(super) fn declared(&self, id: &Identity) -> Option<u64> {
        let (rule, scenario, key) = id;
        let declaration = |name: &str| {
            self.declared_waivers
                .get(&json!([rule, name, key]).to_string())
                .and_then(|w| w["count"].as_u64())
        };
        let signature = self
            .evidence
            .get(scenario)
            .and_then(|r| r["signature"].as_str());
        let named = declaration(scenario);
        let alias = signature.filter(|s| s != scenario).and_then(declaration);
        // An early failure can leave a named build without its concrete
        // signature. That can hide an older allowance for this key only.
        let unresolved = signature.is_none()
            && !scenario.contains(";target=")
            && self.declared_waivers.values().any(|w| {
                w["rule"] == rule.as_str()
                    && w["scenario"]
                        .as_str()
                        .is_some_and(|s| s.contains(";target="))
                    && w["key"] == json!(key)
            });
        let known = self.waivers_known && !unresolved && !(named.is_some() && alias.is_some());
        known.then(|| named.or(alias).unwrap_or_default())
    }
}

// An explicit usage gap can preserve a positive result for direct checks.
// Older reports and runs without actual rule or unit evidence stay partial.
fn direct_complete(r: &Run, usage_rules: &[&str]) -> bool {
    let e = &r.execution;
    let present = |v: &Value| v.as_str().is_some_and(|s| !s.trim().is_empty());
    r.exit_code < 2
        || (r.exit_code == 2
            && r.coverage.usage_only_gap
            && !r.coverage.gaps.is_empty()
            && r.coverage.gaps.iter().all(|g| g["code"] == "uncovered_cfg")
            && !e.units.is_empty()
            && valid_signatures(e)
            && e.scenario.as_deref().is_some_and(|s| !s.trim().is_empty())
            && ["profile", "target"]
                .iter()
                .all(|&k| present(&e.configuration[k]))
            && ["release", "host", "commit"]
                .iter()
                .all(|&k| present(&e.compiler[k]))
            && !usage_rules.is_empty()
            && usage_rules.iter().all(|&id| {
                e.usage_roots[id].as_object().is_some_and(|m| {
                    m.values().all(|reasons| {
                        reasons
                            .as_array()
                            .is_some_and(|a| a.iter().all(Value::is_string))
                    })
                })
            }))
}

fn valid_signatures(e: &Execution) -> bool {
    e.unit_cfg.keys().eq(e.units.iter())
        && e.unit_cfg
            .values()
            .all(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn check_run(r: &Run, schema: u32, aggregate: bool) -> Result<(), String> {
    if schema == 2
        && let Some(sha) = &r.execution.checked_sha
        && (!matches!(sha.len(), 40 | 64) || !sha.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid checked revision".into());
    }
    let expected = match r.verdict.as_str() {
        "PASS" | "OBSERVED" => 0,
        "VIOLATION" => 1,
        "INCOMPLETE" => 2,
        "CONFIG_ERROR" => 3,
        _ => return Err(format!("unknown verdict {}", r.verdict)),
    };
    if r.exit_code != expected {
        return Err("report verdict and exit code disagree".into());
    }
    let valid = if !r.configuration_errors.is_empty() {
        r.exit_code == 3
    } else if !r.coverage.gaps.is_empty() {
        r.exit_code == 2
    } else {
        r.exit_code <= 1
    };
    if !valid {
        return Err("report diagnostics contradict its verdict".into());
    }
    if schema == 2 && !aggregate && r.exit_code < 2 && !valid_signatures(&r.execution) {
        return Err("complete report lacks a valid cfg signature for each selected unit".into());
    }
    Ok(())
}
fn scope(r: &Run, usage_rules: &[&str]) -> Value {
    let files: BTreeMap<_, _> = r
        .execution
        .inputs
        .iter()
        .map(|input| (&input.file, &input.sha256))
        .collect();
    json!({"signature":r.execution.scenario,"complete":r.exit_code<2,"direct_complete":direct_complete(r, usage_rules),"configuration":r.execution.configuration,"compiler":r.execution.compiler,
        "units":r.execution.units,"unit_cfg":r.execution.unit_cfg,"files":files,"exclusions":r.coverage.exclusions,"gaps":r.coverage.gaps})
}
pub(super) fn parse(value: &Value) -> Result<Input, String> {
    let d: Document = serde_json::from_value(value.clone())
        .map_err(|e| format!("invalid CrateLens report: {e}"))?;
    if !matches!(d.schema_version, 1 | 2) {
        return Err(format!("unsupported report schema {}", d.schema_version));
    }
    check_run(&d.overall, d.schema_version, !d.scenarios.is_empty())?;
    if d.overall.exit_code < 2 {
        let expected = if d.findings.iter().any(|f| f["severity"] == "error") {
            "VIOLATION"
        } else if d.gating {
            "PASS"
        } else {
            "OBSERVED"
        };
        if d.overall.verdict != expected {
            return Err("report findings or policy mode contradict its verdict".into());
        }
    }
    if d.scenarios
        .values()
        .any(|r| r.exit_code > d.overall.exit_code)
    {
        return Err("report omits a more severe scenario verdict".into());
    }
    if d.schema_version == 2 {
        if !value["scenarios"].is_object()
            || d.gating && d.overall.exit_code < 2 && d.policy_snapshot.is_none()
        {
            return Err("schema 2 report lacks scenarios or required policy snapshot".into());
        }
        if !d.gating && (!d.findings.is_empty() || d.policy_snapshot.is_some()) {
            return Err(
                "a report without a policy cannot have findings or a policy snapshot".into(),
            );
        }
    }
    let snapshot = d
        .policy_snapshot
        .filter(|_| d.schema_version == 2)
        .or_else(|| {
            (!d.gating && d.overall.verdict == "OBSERVED" && d.rule_ids.is_empty())
                .then(|| json!({"rules":{},"waivers":[],"scenarios":{},"coverage":[]}))
        });
    let mut rules: BTreeMap<_, _> = d
        .rule_ids
        .iter()
        .map(|r| (r.clone(), Value::Null))
        .collect();
    if let Some(s) = &snapshot {
        let map = s["rules"]
            .as_object()
            .ok_or("invalid policy rules snapshot")?;
        if !s["waivers"].is_array()
            || !s["scenarios"].is_object()
            || !s["coverage"].is_array()
            || map.keys().collect::<BTreeSet<_>>() != d.rule_ids.iter().collect()
        {
            return Err("invalid policy snapshot or inconsistent rule IDs".into());
        }
        rules.extend(map.clone());
    }
    let usage_rules = rules
        .iter()
        .filter(|(_, rule)| d.gating && rule["kind"] == "unreferenced")
        .map(|(id, _)| id.as_str())
        .collect::<Vec<_>>();
    let mut evidence = BTreeMap::new();
    if d.scenarios.is_empty() {
        if let Some(name) = &d.overall.execution.scenario {
            evidence.insert(name.clone(), scope(&d.overall, &usage_rules));
        } else if d.schema_version == 2 && d.overall.exit_code < 2 && !d.findings.is_empty() {
            return Err("missing scenario for completed findings".into());
        }
    } else {
        let mut errors = BTreeSet::new();
        if d.schema_version == 2 {
            for finding in &d.findings {
                let name = finding["scenario"]
                    .as_str()
                    .ok_or("missing finding scenario")?;
                if !d.scenarios.contains_key(name) {
                    return Err(format!("finding names an unknown scenario {name}"));
                }
                if finding["severity"] == "error" {
                    errors.insert(name);
                }
            }
        }
        let mut revision = d.overall.execution.checked_sha.as_ref();
        for (name, run) in &d.scenarios {
            check_run(run, d.schema_version, false)?;
            if d.schema_version == 2 {
                if let Some(sha) = &run.execution.checked_sha
                    && revision.replace(sha).is_some_and(|known| known != sha)
                {
                    return Err(format!("scenario {name} has a different checked revision"));
                }
                if run.exit_code < 2
                    && (errors.contains(name.as_str()) != (run.exit_code == 1)
                        || d.gating == (run.verdict == "OBSERVED"))
                {
                    return Err(format!("scenario {name} findings contradict its verdict"));
                }
            }
            evidence.insert(name.clone(), scope(run, &usage_rules));
        }
    }
    let mut declared_waivers = BTreeMap::new();
    let mut unavailable = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for count in d.waiver_counts {
        if snapshot.is_none() && count.allowed > 0 {
            let waiver = json!({"rule":count.rule,"scenario":count.scenario,"key":count.key,"count":count.allowed});
            let id = json!([count.rule, count.scenario, count.key]).to_string();
            declared_waivers.insert(id, waiver);
        }
        if count.open != count.observed.saturating_sub(count.allowed) {
            return Err("inconsistent open count".into());
        }
        if d.schema_version == 2 {
            let (n, limit) = (count.observed, count.allowed);
            let consistent = match count.status.as_str() {
                "open" => limit == 0 && n > 0,
                "active" => limit > 0 && n >= limit,
                "unused_allow" => n < limit,
                // A failed sibling can leave usage incomplete in a passing run.
                "incomplete" => n < limit && d.overall.exit_code >= 2,
                "outside-scenario" => limit > 0 && !evidence.contains_key(&count.scenario),
                "not-applicable-on-host" => {
                    limit > 0
                        && evidence.get(&count.scenario).is_some_and(|run| {
                            run["exclusions"].as_array().is_some_and(|xs| {
                                xs.iter().any(|x| x["code"] == "not-applicable-on-host")
                            })
                        })
                }
                _ => false,
            };
            if !consistent {
                return Err("waiver status contradicts its counts".into());
            }
        }
        let id = (count.rule, count.scenario, count.key);
        if unavailable.contains_key(&id) || counts.contains_key(&id) {
            return Err("ambiguous count identity".into());
        }
        if matches!(
            count.status.as_str(),
            "outside-scenario" | "not-applicable-on-host"
        ) {
            if count.observed != 0 {
                return Err("an inapplicable waiver cannot have observations".into());
            }
            unavailable.insert(id, (count.status, count.allowed));
            continue;
        }
        if !evidence.contains_key(&id.1) {
            return Err("unknown count scenario".into());
        }
        counts.insert(id, (count.observed, count.allowed, count.open));
    }
    if let Some(s) = &snapshot {
        // A fully covered finding disappears, but its count may not.
        // Concrete declarations can apply to several named executions.
        let mut selected = BTreeMap::<&str, BTreeSet<&str>>::new();
        for (name, run) in &evidence {
            if run["direct_complete"] == true {
                selected.entry(name).or_default().insert(name);
                if let Some(alias) = run["signature"].as_str() {
                    selected.entry(alias).or_default().insert(name);
                }
            }
        }
        for w in s["waivers"].as_array().expect("validated waiver list") {
            let rule = w["rule"].as_str().ok_or("missing waiver rule")?;
            let scenario = w["scenario"].as_str().ok_or("missing waiver scenario")?;
            let key: Key =
                serde_json::from_value(w["key"].clone()).map_err(|_| "invalid waiver key")?;
            let count = w["count"]
                .as_u64()
                .filter(|n| *n > 0)
                .ok_or("invalid waiver limit")?;
            for &name in selected.get(scenario).into_iter().flatten() {
                let id = (rule.to_owned(), name.to_owned(), key.clone());
                let actual = counts.get(&id).map(|row| row.1).or_else(|| {
                    let (status, limit) = unavailable.get(&id)?;
                    (status == "not-applicable-on-host").then_some(*limit)
                });
                if actual != Some(count) {
                    return Err("missing or inconsistent count for declared waiver".into());
                }
            }
            let id = json!([rule, scenario, key]).to_string();
            if declared_waivers.insert(id, w.clone()).is_some() {
                return Err("duplicate waiver declaration".into());
            }
        }
    }
    Ok(Input {
        declared_waivers,
        sha: d.overall.execution.checked_sha,
        version: d.analyzer_version,
        verdict: d.overall.verdict,
        // Schema 1 can identify declared rules and observed allowances
        // without preserving all their settings. A failed load cannot.
        policy_known: snapshot.is_some()
            || (d.schema_version == 1
                && d.gating
                && (d.overall.exit_code < 2 || !d.rule_ids.is_empty())),
        waivers_known: snapshot.is_some()
            || (d.schema_version == 1 && d.gating && d.overall.exit_code < 2),
        unavailable,
        rules,
        snapshot,
        counts,
        evidence,
        findings: d.findings,
        gating: d.gating,
    })
}
