use super::observations::Observations;
use crate::report::Severity;
use crate::repository::git;
use glob::{MatchOptions, Pattern};
use serde::Deserialize;
use std::{collections::BTreeSet, fs, path::Path};

fn default_patterns() -> Vec<String> {
    vec!["**/*.rs".into()]
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LimitsPolicy {
    #[serde(default = "default_patterns")]
    include: Vec<String>,
    warn_file_lines: Option<usize>,
    #[serde(default)]
    files: Vec<FileLimit>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLimit {
    path: String,
    max_lines: usize,
    severity: Level,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Warn,
    Error,
}

fn pattern(value: &str) -> Result<Pattern, String> {
    if !crate::workspace_paths::policy_path(value) {
        return Err(format!(
            "limits paths must be repository-relative POSIX patterns: {value}"
        ));
    }
    Pattern::new(value).map_err(|e| format!("invalid limits pattern {value}: {e}"))
}
impl LimitsPolicy {
    pub(crate) fn has_thresholds(&self) -> bool {
        !self.files.is_empty() || (self.warn_file_lines.is_some() && !self.include.is_empty())
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut paths = BTreeSet::new();
        for f in &self.files {
            pattern(&f.path)?;
            if !paths.insert(&f.path) {
                return Err(format!("duplicate file limit: {}", f.path));
            }
        }
        for p in &self.include {
            pattern(p)?;
        }
        Ok(())
    }
}

pub(super) fn check(root: &Path, policy: &LimitsPolicy, out: &mut Observations) {
    if let Err(e) = inventory(root, policy, out) {
        out.missing(e);
    }
}

fn inventory(root: &Path, policy: &LimitsPolicy, out: &mut Observations) -> Result<(), String> {
    let bytes = git(root, &["rev-parse", "--show-toplevel"])?;
    let repo = crate::workspace_paths::canonical(Path::new(
        std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())?
            .trim_end_matches(['\r', '\n']),
    ))
    .map_err(|e| e.to_string())?;
    let output = git(&repo, &["ls-files", "--cached", "--deduplicate", "-z"])?;
    let mut tracked = BTreeSet::new();
    for raw in output.split(|c| *c == 0).filter(|p| !p.is_empty()) {
        let path = std::str::from_utf8(raw).map_err(|_| "tracked file path is not UTF-8")?;
        tracked.insert(path);
    }
    let mut rules = Vec::new();
    if let Some(max) = policy.warn_file_lines {
        for path in &policy.include {
            rules.push((pattern(path)?, (max, Severity::Warning)));
        }
    }
    for file in &policy.files {
        if !file.path.contains(['*', '?', '[']) && !tracked.contains(file.path.as_str()) {
            out.missing(format!(
                "required tracked file {} is absent from Git",
                file.path
            ));
            continue;
        }
        let severity = match file.severity {
            Level::Warn => Severity::Warning,
            Level::Error => Severity::Error,
        };
        rules.push((pattern(&file.path)?, (file.max_lines, severity)));
    }
    let mut unmatched: BTreeSet<_> = rules.iter().map(|(p, _)| p.as_str()).collect();
    let options = MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    for file in tracked {
        // Every match establishes coverage. Only the last one sets the limit.
        let mut selected = None;
        for (pattern, limit) in &rules {
            if pattern.matches_with(file, options) {
                unmatched.remove(pattern.as_str());
                selected = Some(*limit);
            }
        }
        let Some((max, severity)) = selected else {
            continue;
        };
        let path = repo.join(file);
        match crate::workspace_paths::canonical(&path).and_then(|p| {
            if !p.starts_with(&repo) {
                return Err(std::io::Error::other(
                    "file resolves outside the repository",
                ));
            }
            if !p.metadata()?.is_file() {
                return Err(std::io::Error::other("tracked path is not a regular file"));
            }
            fs::read(p)
        }) {
            Ok(bytes) => {
                let lines = physical_lines(&bytes);
                if lines > max {
                    out.record(
                        "limits.file_lines",
                        "workspace",
                        file,
                        file,
                        format!("{lines} physical lines exceed limit {max}"),
                        severity,
                    );
                    if let Some(location) =
                        out.findings.last_mut().and_then(|f| f.location.as_mut())
                    {
                        location.line = max.saturating_add(1);
                    }
                }
            }
            Err(e) => out.missing(format!("cannot read tracked file {file}: {e}")),
        }
    }
    out.unmatched_limits = unmatched.into_iter().map(str::to_owned).collect();
    Ok(())
}

fn physical_lines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&c| c == b'\n').count()
        + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"))
}
