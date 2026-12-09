mod render;

use serde::Serialize;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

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

#[derive(Serialize)]
pub(crate) struct Report {
    pub schema_version: u32,
    pub gating: bool,
    pub verdict: &'static str,
    pub exit_code: u8,
    pub rule_ids: BTreeSet<String>,
    pub waiver_counts: Vec<crate::waivers::WaiverCount>,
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

    pub fn write(&self, format: Format, mut writer: impl Write) -> io::Result<()> {
        match format {
            Format::Text => render::text(self, writer),
            Format::Markdown => render::markdown(self, writer),
            Format::Json | Format::Sarif => {
                if format == Format::Json {
                    serde_json::to_writer_pretty(&mut writer, self)?;
                } else {
                    serde_json::to_writer_pretty(&mut writer, &render::sarif(self))?;
                }
                writeln!(writer)
            }
        }
    }
}

pub(crate) fn checked_sha(root: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    let sha = std::str::from_utf8(&out.stdout).ok()?.trim();
    (out.status.success()
        && matches!(sha.len(), 40 | 64)
        && sha.bytes().all(|b| b.is_ascii_hexdigit()))
    .then(|| sha.to_owned())
}
