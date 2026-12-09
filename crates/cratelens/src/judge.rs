use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Reference {
    pub source: String,
    pub source_module: String,
    pub target: String,
    pub via: Vec<String>,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug)]
pub(crate) struct Rule {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Finding<'a> {
    pub file: &'a str,
    pub line: usize,
    pub column: usize,
    pub rule: &'a str,
    pub source: &'a str,
    pub target: &'a str,
    pub kind: &'a str,
    pub reason: &'a str,
}

pub(crate) struct Decision<'a> {
    pub verdict: &'static str,
    pub exit: u8,
    pub findings: BTreeSet<Finding<'a>>,
}

// A terminal recursive wildcard covers the named module itself and its descendants.
fn matches(pattern: &str, path: &str) -> bool {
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

pub(crate) fn judge<'a>(
    rules: Option<&'a [Rule]>,
    references: &'a [Reference],
    incomplete: bool,
) -> Decision<'a> {
    let mut findings = BTreeSet::new();
    for rule in rules.unwrap_or_default() {
        for hit in references {
            if (matches(&rule.from, &hit.source_module) || matches(&rule.from, &hit.source))
                && rule.to.iter().any(|target| {
                    matches(target, &hit.target) || hit.via.iter().any(|path| matches(target, path))
                })
            {
                findings.insert(Finding {
                    file: &hit.file,
                    line: hit.line,
                    column: hit.column,
                    rule: &rule.id,
                    source: &hit.source,
                    target: &hit.target,
                    kind: &hit.kind,
                    reason: &rule.reason,
                });
            }
        }
    }
    let (verdict, exit) = if incomplete {
        ("INCOMPLETE", 2)
    } else if !findings.is_empty() {
        ("VIOLATION", 1)
    } else if rules.is_none() {
        ("OBSERVED", 0)
    } else {
        ("PASS", 0)
    };
    Decision {
        verdict,
        exit,
        findings,
    }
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
        };
        let rules = [rule];
        let hits = [hit];
        let partial = judge(Some(&rules), &hits, true);
        assert_eq!((partial.exit, partial.findings.len()), (2, 1));
        assert_eq!(judge(Some(&rules), &hits, false).exit, 1);
        assert_eq!(judge(Some(&rules), &[], false).verdict, "PASS");
        assert_eq!(judge(None, &hits, false).verdict, "OBSERVED");
        assert!(!matches("app::domain::**", "app::domains"));
    }
}
