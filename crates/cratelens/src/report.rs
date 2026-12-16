mod render;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Severity {
    #[default]
    Error,
    Warning,
}

impl Copy for Severity {}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Paths {
    pub source: String,
    pub target: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub origin: String,
}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Hop {
    pub paths: Paths,
    pub source: String,
    pub target: String,
    pub count: usize,
    pub location: Location,
    // Only internal edges need site ranks. Each entry ends at the
    // one-based rank of its last occurrence in the union for this edge.
    #[serde(skip)]
    pub sites: Vec<(usize, Location)>,
}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Finding {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    pub location: Option<Location>,
    pub rule: String,
    pub source: String,
    pub target: String,
    pub kind: String,
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<Paths>,
    pub reason: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<Location>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hops: Vec<Hop>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_from: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<Hop>,
    // Internal identity for deduplication across units, never a waiver key.
    #[serde(skip)]
    pub occurrence: (u64, usize),
}

impl Finding {
    pub fn evidence_key(&self, source: &str, target: &str) -> EvidenceKey {
        EvidenceKey {
            source: source.into(),
            target: target.into(),
            kind: self.kind.clone(),
            origin: self.origin.clone(),
        }
    }

    pub fn display(&self) -> (&str, &str) {
        match &self.paths {
            Some(p) => (&p.source, &p.target),
            None => (&self.source, &self.target),
        }
    }
}

#[derive(Clone, Default, Debug, PartialEq)]
pub(crate) enum Format {
    #[default]
    Text,
    Json,
    Markdown,
    Sarif,
}

impl Copy for Format {}

impl Format {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            "markdown" => Some(Self::Markdown),
            "sarif" => Some(Self::Sarif),
            _ => None,
        }
    }
}

pub(crate) const INACTIVE_LIMIT: usize = 12;

#[derive(Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub(crate) struct InactiveItem {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub unit: String,
    pub condition: String,
}

#[derive(Default, Serialize)]
pub(crate) struct Execution {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub usage_roots: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    pub checked_sha: Option<String>,
    pub workspace_prefix: Option<String>,
    pub scenario: Option<String>,
    pub compiler: Option<Compiler>,
    pub configuration: Option<Configuration>,
    pub units: Vec<String>,
    pub unit_cfg: BTreeMap<String, String>,
    pub inputs: Vec<Input>,
    pub inactive_items: Vec<InactiveItem>,
    pub inactive_items_truncated: bool,
}

#[derive(Serialize)]
pub(crate) struct Compiler {
    pub release: String,
    pub commit: String,
    pub host: String,
}

#[derive(Serialize)]
pub(crate) struct Configuration {
    pub profile: String,
    pub target: String,
    pub requested_features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub(crate) struct Input {
    pub file: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Diagnostic {
    pub code: String,
    pub detail: String,
}

impl Diagnostic {
    pub fn parse(text: &str) -> Self {
        let (code, detail) = text.split_once(": ").unwrap_or(("driver_io_error", text));
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Coverage {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub usage_only_gap: bool,
    pub gaps: Vec<Diagnostic>,
    pub exclusions: Vec<Diagnostic>,
}

pub(crate) fn rust_evidence(kind: &str) -> bool {
    kind != "limits.file_lines" && !kind.starts_with("manifest.")
}

// File and package names are independent of Rust evidence generations.
pub(crate) fn unproven(kind: &str, source: &str, target: &str) -> bool {
    rust_evidence(kind)
        && [source, target]
            .iter()
            .any(|p| p.starts_with("unproven:rust1["))
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvidenceKey {
    pub source: String,
    pub target: String,
    pub kind: String,
    pub origin: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct WaiverCount {
    pub rule: String,
    pub scenario: String,
    pub key: EvidenceKey,
    pub observed: usize,
    pub allowed: usize,
    pub open: usize,
    pub status: &'static str,
}

#[derive(Serialize)]
pub(crate) struct ScenarioReport {
    pub execution: Execution,
    pub coverage: Coverage,
    pub configuration_errors: Vec<String>,
    pub verdict: &'static str,
    pub exit_code: u8,
}

#[derive(Serialize)]
pub(crate) struct Report {
    pub schema_version: u32,
    pub rust_evidence_version: u32,
    pub analysis_scope: String,
    pub analyzer_version: &'static str,
    pub scenarios: BTreeMap<String, ScenarioReport>,
    pub policy_snapshot: Option<Value>,
    pub comparison: Option<Value>,
    pub gating: bool,
    pub verdict: &'static str,
    pub exit_code: u8,
    pub rule_ids: BTreeSet<String>,
    pub waiver_counts: Vec<WaiverCount>,
    pub coverage: Coverage,
    pub configuration_errors: Vec<String>,
    pub findings: Vec<Finding>,
    pub execution: Execution,
}

impl Default for Report {
    fn default() -> Self {
        Self {
            schema_version: 2,
            rust_evidence_version: 1,
            analysis_scope: "Reference checks cover selected builds only. Inactive cfg samples can miss entire regions, including inline statements.".into(),
            analyzer_version: env!("CARGO_PKG_VERSION"),
            scenarios: BTreeMap::new(),
            policy_snapshot: None,
            comparison: None,
            gating: false,
            verdict: "OBSERVED",
            exit_code: 0,
            rule_ids: BTreeSet::new(),
            waiver_counts: vec![],
            coverage: Coverage::default(),
            configuration_errors: vec![],
            findings: vec![],
            execution: Execution::default(),
        }
    }
}

impl Report {
    // Count uses of allowances, not declarations. A shared allowance can
    // cover observations in more than one selected scenario.
    pub(crate) fn policy_notice(&self) -> Option<String> {
        if self.verdict == "OBSERVED" {
            return Some("No policy applied. Use --config cratelens.toml to require one or see 'cratelens init --help'.".into());
        }
        if !matches!(self.verdict, "PASS" | "VIOLATION") {
            return None;
        }
        let snapshot = self.policy_snapshot.as_ref()?;
        let required = snapshot["coverage"].as_array().map_or(0, Vec::len);
        let declared = snapshot["scenarios"].as_object().map_or(0, |s| s.len());
        let warnings = self
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count();
        let observed: usize = self.waiver_counts.iter().map(|w| w.observed).sum();
        let open: usize = self.waiver_counts.iter().map(|w| w.open).sum();
        let waived = observed - open;
        let exclusions = self.coverage.exclusions.len();
        let rules = self.rule_ids.len();
        let mut notice = if rules == 0 && required == 0 {
            "No rules or required files. See 'cratelens help rules' before relying on this check."
                .to_owned()
        } else if rules == 0 {
            format!("Coverage only. No rule IDs. Required files: {required}.")
        } else {
            format!("Configured rule IDs: {rules}. Required files: {required}.")
        };
        if warnings > 0 {
            notice.push_str(&format!(" Warnings: {warnings}."));
        }
        for (severity, level) in [(Severity::Error, "error"), (Severity::Warning, "warning")] {
            let unused = self
                .findings
                .iter()
                .filter(|f| f.kind == "unused_allow" && f.severity == severity)
                .count();
            if unused > 0 {
                notice.push_str(&format!(" Unused allowances: {unused} ({level})."));
            }
        }
        let unverified = self
            .findings
            .iter()
            .filter(|f| f.kind != "unused_allow")
            .filter(|f| {
                unproven(&f.kind, &f.source, &f.target)
                    || f.edges
                        .iter()
                        .any(|e| unproven(&f.kind, &e.source, &e.target))
            })
            .count();
        if unverified > 0 {
            notice.push_str(&format!(" Findings with unverified Rust declarations: {unverified}. Those keys cannot be waived. See 'cratelens help waivers'."));
        }
        if exclusions > 0 {
            notice.push_str(&format!(" Exclusions: {exclusions}."));
        }
        if observed != 0 {
            notice.push_str(&format!(
                " Counted occurrences across builds: {observed} observed, {waived} waived, {open} open."
            ));
        }
        if self.findings.iter().any(|f| f.kind == "vacuous_rule") {
            notice.push_str(" Some rules permit every candidate.");
        }
        if self.findings.iter().any(|f| f.kind == "rule_target_absent") {
            notice.push_str(" Some rule targets were absent in at least one selected build.");
        }
        if declared > self.scenarios.len() {
            notice.push_str(&format!(
                " Selected {} of {declared} named scenarios. Omit build options to run all.",
                self.scenarios.len()
            ));
        }
        Some(notice)
    }

    pub(crate) fn add_scenario(&mut self, name: String, mut run: Report) {
        run.finish();
        let tagged = |entry: &Diagnostic| Diagnostic {
            code: entry.code.clone(),
            detail: format!("[{name}] {}", entry.detail),
        };
        self.coverage
            .gaps
            .extend(run.coverage.gaps.iter().map(tagged));
        self.coverage
            .exclusions
            .extend(run.coverage.exclusions.iter().map(tagged));
        self.configuration_errors.extend(
            run.configuration_errors
                .iter()
                .map(|e| format!("[{name}] {e}")),
        );
        for f in &mut run.findings {
            f.scenario = Some(name.clone());
        }
        self.findings.extend(run.findings);
        self.waiver_counts.extend(run.waiver_counts);
        self.rule_ids.extend(run.rule_ids);
        self.execution.checked_sha = run.execution.checked_sha.clone();
        self.execution.workspace_prefix = run.execution.workspace_prefix.clone();
        self.gating |= run.gating;
        self.scenarios.insert(
            name,
            ScenarioReport {
                execution: run.execution,
                coverage: run.coverage,
                configuration_errors: run.configuration_errors,
                verdict: run.verdict,
                exit_code: run.exit_code,
            },
        );
    }

    pub(crate) fn finish_named_counts(&mut self) {
        let mut selected: BTreeSet<&str> = self.scenarios.keys().map(String::as_str).collect();
        selected.extend(
            self.scenarios
                .values()
                .filter_map(|s| s.execution.scenario.as_deref()),
        );
        let mut outside = BTreeSet::new();
        self.waiver_counts.retain(|w| {
            w.status != "outside-scenario"
                || (!selected.contains(w.scenario.as_str())
                    && outside.insert((w.rule.clone(), w.scenario.clone(), w.key.clone())))
        });
        self.waiver_counts
            .sort_by(|a, b| (&a.rule, &a.scenario, &a.key).cmp(&(&b.rule, &b.scenario, &b.key)));
    }
    pub fn finish(&mut self) {
        self.findings.sort();
        self.coverage.gaps.sort();
        self.coverage.gaps.dedup();
        self.coverage.exclusions.sort();
        self.coverage.exclusions.dedup();
        (self.verdict, self.exit_code) = if !self.configuration_errors.is_empty() {
            ("CONFIG_ERROR", 3)
        } else if !self.coverage.gaps.is_empty() {
            ("INCOMPLETE", 2)
        } else if self.findings.iter().any(|f| f.severity == Severity::Error) {
            ("VIOLATION", 1)
        } else if self.gating {
            ("PASS", 0)
        } else {
            ("OBSERVED", 0)
        };
    }
}
