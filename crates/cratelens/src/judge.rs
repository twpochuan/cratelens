use crate::report::{Finding, Location, Severity};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Default, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Declaration {
    pub candidate: bool,
    pub derived_in: Option<String>,
    pub exposed_by: Option<String>,
    pub owner_type: Option<(String, String)>,
    pub roots: Vec<String>,
    pub trait_member: Option<(String, String)>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Export {
    pub key: String,
    pub paths: Vec<String>,
    pub upstream: Vec<(String, String)>,
}

#[derive(Clone, Default, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Reference {
    #[serde(default)]
    pub usage: Option<Declaration>,
    pub api_owner: Option<String>,
    #[serde(skip)]
    pub publishable_api: bool,
    #[serde(skip)]
    pub test_unit: bool,
    pub source: String,
    pub source_module: String,
    pub target: String,
    pub via: Vec<String>,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub occurrence: (u64, usize),
    pub substitution: Option<u64>,
    #[serde(default)]
    pub forwarded: Vec<(u64, u64)>,
    #[serde(default)]
    pub conditional: Vec<(u8, u64)>,
    #[serde(default)]
    pub target_module: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub target_unit: String,
    #[serde(default)]
    pub impl_trait: Option<String>,
    #[serde(default)]
    pub import_leaf: Option<String>,
    #[serde(default)]
    pub upstream: Vec<(String, String)>,
    #[serde(default)]
    pub exports: Vec<Export>,
}

impl Reference {
    pub(crate) fn location(&self) -> Location {
        Location {
            file: self.file.clone(),
            line: self.line,
            column: self.column,
            message: String::new(),
        }
    }
    pub(crate) fn is_dependency(&self) -> bool {
        !matches!(
            self.kind.as_str(),
            "construct"
                | "usage_export"
                | "module"
                | "definition"
                | "api"
                | "api_hidden"
                | "unsafe"
                | "ffi"
        )
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Rule {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub reason: String,
}

// Only explicit standard library OS namespaces depend on a target family.
pub(crate) fn target_family(pattern: &str) -> Option<&str> {
    pattern
        .strip_prefix("std::os::")?
        .split("::")
        .next()
        .filter(|p| matches!(*p, "windows" | "unix"))
}

// A terminal recursive wildcard covers the named module itself and its descendants.
pub(crate) fn matches(pattern: &str, path: &str) -> bool {
    match pattern.strip_suffix("::**") {
        Some(root) => {
            path == root
                || path
                    .strip_prefix(root)
                    .is_some_and(|tail| tail.starts_with("::"))
        }
        None => pattern == "**" || pattern == path,
    }
}

// Match the rule in each unit first. A shared reference can reach the
// same target through different paths. Keep just the matching paths as
// evidence, without spending another allowance for each route.
pub(crate) fn distinct(findings: Vec<Finding>) -> Vec<Finding> {
    let mut sites = BTreeMap::<Finding, BTreeSet<String>>::new();
    for mut hit in findings {
        let via = std::mem::take(&mut hit.via);
        sites.entry(hit).or_default().extend(via);
    }
    sites
        .into_iter()
        .map(|(mut hit, via)| {
            hit.via = via.into_iter().collect();
            hit
        })
        .collect()
}

pub(crate) fn direct(rules: &[Rule], refs: &[Reference]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in rules {
        for r in refs {
            if matches!(
                r.kind.as_str(),
                "usage_export"
                    | "definition"
                    | "module"
                    | "api"
                    | "api_hidden"
                    | "construct"
                    | "unsafe"
                    | "ffi"
            ) {
                continue;
            }
            if (matches(&rule.from, &r.source_module) || matches(&rule.from, &r.source))
                && rule
                    .to
                    .iter()
                    .any(|t| matches(t, &r.target) || r.via.iter().any(|v| matches(t, v)))
            {
                findings.push(Finding {
                    rule: rule.id.clone(),
                    source: r.source.clone(),
                    target: r.target.clone(),
                    kind: r.kind.clone(),
                    origin: if r.origin.is_empty() {
                        "source".into()
                    } else {
                        r.origin.clone()
                    },
                    reason: rule.reason.clone(),
                    via: r.via.clone(),
                    severity: Severity::Error,
                    location: Some(r.location()),
                    occurrence: r.occurrence,
                    ..Default::default()
                });
            }
        }
    }
    distinct(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_retains_attributed_hits_and_prefixes_respect_module_boundaries() {
        let rule = Rule {
            id: "domain".into(),
            from: "app::domain::**".into(),
            to: vec!["std::**".into()],
            reason: "Keep the domain portable".into(),
        };
        let hit = Reference {
            source: "app::domain::run".into(),
            source_module: "app::domain".into(),
            target: "core::mem::drop".into(),
            via: vec!["std::mem::drop".into()],
            kind: "path".into(),
            file: "app/src/lib.rs".into(),
            line: 4,
            column: 8,
            ..Default::default()
        };
        let rules = [rule];
        let hits = [hit];
        let mut report = crate::report::Report {
            gating: true,
            findings: direct(&rules, &hits),
            ..Default::default()
        };
        report.finish();
        assert_eq!(report.exit_code, 1);
        report.coverage.gaps.push(crate::report::Diagnostic::parse(
            "compile_failed: missing unit",
        ));
        report.finish();
        assert_eq!((report.exit_code, report.findings.len()), (2, 1));
        assert_eq!(report.findings[0].via, ["std::mem::drop"]);
        assert!(!matches("app::domain::**", "app::domains"));
    }
}
