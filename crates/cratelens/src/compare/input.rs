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
    pub verdict: String,
    pub rules: BTreeMap<String, Value>,
    pub snapshot: Option<Value>,
    pub counts: BTreeMap<Identity, (u64, u64, u64)>,
    pub evidence: BTreeMap<String, Value>,
    pub findings: Vec<Value>,
    pub gating: bool,
    pub declared_waivers: BTreeMap<String, Value>,
}
fn check_run(r: &Run, schema: u32, aggregate: bool) -> Result<(), String> {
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
    if schema == 2 && !aggregate && r.exit_code < 2 {
        let cfg = &r.execution.unit_cfg;
        if cfg.keys().ne(r.execution.units.iter())
            || cfg
                .values()
                .any(|v| v.len() != 64 || !v.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(
                "complete report lacks a valid cfg signature for each selected unit".into(),
            );
        }
    }
    Ok(())
}
fn scope(r: &Run) -> Value {
    let files: BTreeMap<_, _> = r
        .execution
        .inputs
        .iter()
        .map(|input| (&input.file, &input.sha256))
        .collect();
    json!({"complete":r.exit_code<2,"configuration":r.execution.configuration,"compiler":r.execution.compiler,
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
    if d.schema_version == 2
        && (!value["scenarios"].is_object()
            || d.gating && d.overall.exit_code < 2 && d.policy_snapshot.is_none())
    {
        return Err("schema 2 report lacks scenarios or required policy snapshot".into());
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
    let mut evidence = BTreeMap::new();
    if d.scenarios.is_empty() {
        evidence.insert(
            d.overall.execution.scenario.clone().unwrap_or_default(),
            scope(&d.overall),
        );
    } else {
        for (name, run) in &d.scenarios {
            check_run(run, d.schema_version, false)?;
            evidence.insert(name.clone(), scope(run));
        }
    }
    let mut declared_waivers = BTreeMap::new();
    let mut counts = BTreeMap::new();
    for count in d.waiver_counts {
        if count.allowed > 0 {
            let waiver = json!({"rule":count.rule,"scenario":count.scenario,"key":count.key,"count":count.allowed});
            let id = json!([count.rule, count.scenario, count.key]).to_string();
            declared_waivers.insert(id, waiver);
        }
        if count.open != count.observed.saturating_sub(count.allowed) {
            return Err("inconsistent open count".into());
        }
        if matches!(
            count.status.as_str(),
            "outside-scenario" | "not-applicable-on-host"
        ) {
            continue;
        }
        if !evidence.contains_key(&count.scenario)
            || counts
                .insert(
                    (count.rule, count.scenario, count.key),
                    (count.observed, count.allowed, count.open),
                )
                .is_some()
        {
            return Err("ambiguous count or scenario identity".into());
        }
    }
    if let Some(s) = &snapshot {
        // Concrete runs may apply legacy scenario aliases. Preserve the declared spelling.
        declared_waivers.clear();
        for w in s["waivers"].as_array().expect("validated waiver list") {
            let id = json!([w["rule"], w["scenario"], w["key"]]).to_string();
            declared_waivers.insert(id, w.clone());
        }
    }
    Ok(Input {
        declared_waivers,
        sha: d.overall.execution.checked_sha,
        verdict: d.overall.verdict,
        rules,
        snapshot,
        counts,
        evidence,
        findings: d.findings,
        gating: d.gating,
    })
}
