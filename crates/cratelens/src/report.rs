mod render;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
pub(crate) struct Hop {
    pub source: String,
    pub target: String,
    pub count: usize,
    pub location: Location,
}

#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Finding {
    pub location: Option<Location>,
    pub rule: String,
    pub source: String,
    pub target: String,
    pub kind: String,
    pub origin: String,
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

#[derive(Default, Serialize)]
pub(crate) struct Execution {
    pub checked_sha: Option<String>,
    pub workspace_prefix: Option<String>,
    pub scenario: Option<String>,
    pub compiler: Option<Compiler>,
    pub configuration: Option<Configuration>,
    pub units: Vec<String>,
    pub inputs: Vec<Input>,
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

#[derive(Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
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
    pub gaps: Vec<Diagnostic>,
    pub exclusions: Vec<Diagnostic>,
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
pub(crate) struct Report {
    pub schema_version: u32,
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
            schema_version: 1,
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
