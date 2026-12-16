mod counts;
mod identity;

pub(crate) use counts::{Conditional, Copies, CountChecks, FORWARDED_PATH, RESOLVED_SUBSTITUTION};

use crate::report::{Finding, Location, Paths};
pub(crate) use identity::{Identity, ScanName};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

#[derive(Clone, Default, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Declaration {
    #[serde(skip)]
    pub receiver: Option<Box<ScanName>>,
    pub candidate: bool,
    pub derived_in: Option<u32>,
    pub written_in: Option<(u32, String)>,
    #[serde(default)]
    pub written_macro: bool,
    #[serde(default)]
    pub generated_by: Vec<(String, u32)>,
    pub exposed_by: Option<u32>,
    #[serde(default)]
    pub inherited_by: Vec<(u32, bool)>,
    #[serde(default)]
    pub inferred_in: Option<u32>,
    #[serde(default)]
    pub linked: Vec<String>,
    pub hidden: bool,
    #[serde(default)]
    pub receivers: Vec<(String, u32, Option<u128>)>,
    pub owner_type: Option<(String, u32)>,
    pub roots: Vec<String>,
    pub trait_member: Option<(String, u32)>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Export {
    pub key: String,
    pub paths: Vec<String>,
    pub upstream: Vec<(String, String)>,
}

#[derive(Clone, Default, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Reference {
    #[serde(skip)]
    pub owner: Option<Rc<str>>,
    #[serde(skip)]
    pub target_owner: Option<Rc<str>>,
    #[serde(skip)]
    pub origin_owner: Option<Rc<str>>,
    pub origin_unit: Option<String>,
    #[serde(default)]
    pub source_key: Identity,
    #[serde(default)]
    pub target_key: Identity,
    #[serde(default)]
    pub origin_key: Identity,
    #[serde(default)]
    pub usage: Option<Declaration>,
    #[serde(default)]
    pub restricted_trait: bool,
    #[serde(default)]
    pub uncertain_parameter: bool,
    #[serde(skip)]
    pub count_evidence: Option<Rc<Conditional>>,
    #[serde(skip)]
    pub repeated_site: Option<usize>,
    #[serde(default)]
    pub unresolved_projection: bool,
    pub categories: (String, String),
    pub api_instances: Option<Vec<u128>>,
    #[serde(default)]
    pub trait_default: bool,
    pub source_index: u32,
    pub target_index: u32,
    pub module_index: u32,
    #[serde(skip)]
    pub publishable_api: bool,
    #[serde(skip)]
    pub test_unit: bool,
    pub source: String,
    pub source_module: String,
    pub target: String,
    pub via: Vec<String>,
    pub former_target: Option<String>,
    pub os_export: Option<String>,
    pub kind: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub occurrence: (u64, usize),
    pub substitution: Option<u64>,
    #[serde(default)]
    pub forwarded: Vec<(u64, u64)>,
    #[serde(default)]
    pub conditional: Vec<((u8, u64), u64)>,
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
    pub route: Vec<(String, u32)>,
    #[serde(default)]
    pub possible_route: Vec<(String, u32)>,
    #[serde(default)]
    pub upstream: Vec<(String, String)>,
    #[serde(default)]
    pub exports: Vec<Export>,
}

fn qualified(owner: Option<&str>, name: &str) -> String {
    match owner {
        Some(scope) => format!("rust1[{scope}]::{name}"),
        None => name.into(),
    }
}

impl Reference {
    pub(crate) fn owner_path(&self, name: &str) -> String {
        qualified(self.owner.as_deref(), name)
    }

    pub(crate) fn destination(&self, name: &str) -> String {
        qualified(self.target_owner.as_deref(), name)
    }

    pub(crate) fn written_macro(&self) -> bool {
        self.categories.1 == "macro"
            && matches!(self.target_key, Identity::Plain | Identity::Shadowed(_))
            && self.origin_unit.is_none()
            && self
                .usage
                .as_ref()
                .is_some_and(|d| d.written_in.is_none() && d.written_macro)
    }

    pub(crate) fn scan_name(&self) -> ScanName {
        if self.written_macro() {
            // A namesake in just one scenario can change the suffix and
            // make the portable key unproven in that build alone.
            (
                self.owner_path(self.target_key.name(&self.target)),
                Vec::new(),
            )
        } else if let Some(link) = self.usage.as_ref().and_then(|d| d.receiver.as_deref()) {
            (self.owner_path(&link.0), link.1.clone())
        } else {
            (self.declaration(), Vec::new())
        }
    }

    pub(crate) fn needs_anchor(&self) -> bool {
        self.written_macro()
            || (self.target_key.unproven()
                && self.usage.as_ref().is_none_or(|d| d.receiver.is_none()))
    }

    pub(crate) fn declaration(&self) -> String {
        let symbol = self.target_key.name(&self.target);
        let Some(scope) = &self.owner else {
            return symbol.into();
        };
        let prefix = if self.target_key.unproven() {
            "unproven:"
        } else {
            ""
        };
        format!("{prefix}rust1[{scope}:{}]::{symbol}", self.categories.1)
    }

    // The compiler can append an ordinal to a shadowed macro.
    // Its shared path selects occurrences but cannot identify a grant.
    pub(crate) fn selected_by(&self, pattern: &str) -> bool {
        matches(pattern, &self.target)
            || self.via.iter().any(|name| matches(pattern, name))
            || matches!(&self.target_key, Identity::Shadowed(name) if matches(pattern, name))
    }

    // The same reviewed identity drives reporting, comparison and waiver counts.
    pub(crate) fn hit(&self, rule: &str, reason: &str) -> Finding {
        let path = self.source_key.name(&self.source);
        let name = self.target_key.name(&self.target);
        // Keep a member's actual definition path available to OS exclusions.
        // Bind its parent category to the source side of the same key.
        let ancestry = name
            .strip_suffix(&self.target)
            .filter(|s| s.starts_with('{'))
            .unwrap_or("");
        let mut source = match &self.owner {
            Some(scope) => format!(
                "rust1[{scope}:{}:{}{ancestry}]::{path}",
                self.categories.0, self.categories.1
            ),
            None => path.into(),
        };
        let target = qualified(
            self.target_owner
                .as_deref()
                .filter(|_| self.target_owner != self.owner),
            if ancestry.is_empty() {
                name
            } else {
                &self.target
            },
        );
        let origin = qualified(
            self.origin_owner
                .as_deref()
                .filter(|_| self.origin_owner != self.owner),
            self.origin_key.name(&self.origin),
        );
        if [&self.source_key, &self.target_key, &self.origin_key]
            .into_iter()
            .any(Identity::unproven)
        {
            source.insert_str(0, "unproven:");
        }
        Finding {
            rule: rule.into(),
            kind: self.kind.clone(),
            source,
            target,
            origin: if origin.is_empty() {
                "source".into()
            } else {
                origin
            },
            paths: Some(Paths {
                source: self.source.clone(),
                target: self.target.clone(),
                origin: self.origin.clone(),
            }),
            reason: reason.into(),
            via: self.via.clone(),
            location: Some(self.location()),
            occurrence: self.occurrence,
            ..Default::default()
        }
    }

    // Additional paths only expand denials. They must never authorize
    // a caller, add a reachability root or change an evidence key.
    pub(crate) fn denied(&self, patterns: &[String], id: &str, reason: &str) -> Option<Finding> {
        if patterns.iter().any(|p| self.selected_by(p)) {
            return Some(self.hit(id, reason));
        }
        let (label, path) = [
            ("previous compiler path", &self.former_target),
            ("public trait path", &self.os_export),
        ]
        .into_iter()
        .find_map(|(label, path)| {
            let path = path.as_ref()?;
            patterns
                .iter()
                .any(|p| matches(p, path))
                .then_some((label, path))
        })?;
        let mut hit = self.hit(id, reason);
        let mut site = self.location();
        site.message = format!("Matched {label} {path}");
        hit.related.push(site);
        Some(hit)
    }

    pub(crate) fn location(&self) -> Location {
        Location {
            file: self.file.clone(),
            line: self.line,
            column: self.column,
            message: String::new(),
        }
    }
    pub(crate) fn is_export(&self) -> bool {
        matches!(self.kind.as_str(), "usage_export" | "usage_hidden")
    }

    pub(crate) fn is_dependency(&self) -> bool {
        !self.is_export()
            && !matches!(
                self.kind.as_str(),
                "construct" | "module" | "definition" | "api" | "api_hidden" | "unsafe" | "ffi"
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

// An unavailable OS selector can name a public trait while a grant names
// its private definition or impl. Only the OS namespace survives in both.
pub(crate) fn same_os_family(pattern: &str, target: &str) -> bool {
    target_family(pattern).is_some_and(|family| target_family(target) == Some(family))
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
    let mut sites =
        BTreeMap::<Finding, (BTreeSet<String>, Option<Paths>, BTreeSet<Location>)>::new();
    for mut hit in findings {
        let via = std::mem::take(&mut hit.via);
        let paths = hit.paths.take();
        let related = std::mem::take(&mut hit.related);
        let (routes, display, witnesses) = sites.entry(hit).or_default();
        witnesses.extend(related);
        routes.extend(via);
        if display.is_none() || paths < *display {
            *display = paths;
        }
    }
    sites
        .into_iter()
        .map(|(mut hit, (via, paths, witnesses))| {
            hit.related = witnesses.into_iter().collect();
            hit.paths = paths;
            hit.via = via.into_iter().collect();
            hit
        })
        .collect()
}

pub(crate) fn direct(
    rules: &[Rule],
    refs: &[Reference],
    gaps: &mut BTreeSet<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut counts = CountChecks::default();
    for rule in rules {
        for r in refs.iter().filter(|r| r.is_dependency()) {
            if (matches(&rule.from, &r.source_module) || matches(&rule.from, &r.source))
                && let Some(mut hit) = r.denied(&rule.to, &rule.id, &rule.reason)
            {
                counts.hit(&mut hit, r.repeated_site, r.count_evidence.as_ref());
                findings.push(hit);
            }
        }
    }
    counts.finish(gaps);
    distinct(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn related_locations_do_not_spend_another_allowance() {
        let reference = Reference {
            target: "core::io::error::Error".into(),
            former_target: Some("std::io::error::Error".into()),
            occurrence: (42, 0),
            ..Reference::default()
        };
        let prior = reference
            .denied(&["std::io::**".into()], "api", "")
            .unwrap();
        let current = reference.hit("api", "");
        let mut another = current.clone();
        another.occurrence.1 += 1;
        let hits = distinct(vec![prior.clone(), current, prior, another]);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].related.len(), 1);
        assert!(hits[1].related.is_empty());
    }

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
            findings: direct(&rules, &hits, &mut BTreeSet::new()),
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
