use super::Observations;
use crate::report::Severity;
use glob::{MatchOptions, Pattern};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path},
    process::Command,
};

fn default_patterns() -> Vec<String> {
    vec!["**/*.rs".into()]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LimitsPolicy {
    #[serde(default = "default_patterns")]
    include: Vec<String>,
    warn_file_lines: Option<usize>,
    #[serde(default)]
    files: Vec<FileLimit>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLimit {
    path: String,
    max_lines: usize,
    severity: Level,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Warn,
    Error,
}

fn pattern(value: &str) -> Result<Pattern, String> {
    if value.is_empty()
        || value.contains('\\')
        || value.split('/').any(|p| matches!(p, "" | "." | ".."))
        || Path::new(value)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "limits paths must be repository-relative POSIX patterns: {value}"
        ));
    }
    Pattern::new(value).map_err(|e| format!("invalid limits pattern {value}: {e}"))
}
impl LimitsPolicy {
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

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let res = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| e.to_string())?;
    if !res.status.success() {
        return Err(format!(
            "enumerate tracked files: {}",
            String::from_utf8_lossy(&res.stderr).trim()
        ));
    }
    Ok(res.stdout)
}

pub(super) fn check(root: &Path, policy: &LimitsPolicy, out: &mut Observations) {
    if let Err(e) = inventory(root, policy, out) {
        out.missing(e);
    }
}

fn inventory(root: &Path, policy: &LimitsPolicy, out: &mut Observations) -> Result<(), String> {
    let bytes = git(root, &["rev-parse", "--show-toplevel"])?;
    let repo = Path::new(
        std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())?
            .trim_end_matches(['\r', '\n']),
    )
    .canonicalize()
    .map_err(|e| e.to_string())?;
    let output = git(&repo, &["ls-files", "--cached", "--deduplicate", "-z"])?;
    let mut tracked = BTreeSet::new();
    for raw in output.split(|c| *c == 0).filter(|p| !p.is_empty()) {
        let path = std::str::from_utf8(raw).map_err(|_| "tracked file path is not UTF-8")?;
        tracked.insert(path);
    }
    let patterns: Vec<_> = policy
        .include
        .iter()
        .map(|p| pattern(p))
        .collect::<Result<_, _>>()?;
    let overrides: Vec<_> = policy
        .files
        .iter()
        .map(|f| Ok((pattern(&f.path)?, f)))
        .collect::<Result<_, String>>()?;
    let options = MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    for file in &policy.files {
        if !file.path.contains(['*', '?', '[']) && !tracked.contains(file.path.as_str()) {
            out.missing(format!(
                "required tracked file {} is absent from Git",
                file.path
            ));
        }
    }
    for file in tracked {
        let matched = overrides
            .iter()
            .rev()
            .find(|(p, _)| p.matches_with(file, options));
        let (max, severity) = match matched {
            Some((_, f)) => (
                f.max_lines,
                match f.severity {
                    Level::Warn => Severity::Warning,
                    Level::Error => Severity::Error,
                },
            ),
            None if patterns.iter().any(|p| p.matches_with(file, options)) => {
                let Some(n) = policy.warn_file_lines else {
                    continue;
                };
                (n, Severity::Warning)
            }
            None => continue,
        };
        let path = repo.join(file);
        match path.canonicalize().and_then(|p| {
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
    Ok(())
}

fn physical_lines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&c| c == b'\n').count()
        + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"))
}
