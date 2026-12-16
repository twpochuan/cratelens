use crate::report::{Compiler, Configuration, Diagnostic, Finding, Report};
use crate::{
    cargo_scan, judge, launcher::Toolchain, policy::Policy, policy_checks, selection::Selection,
    unreferenced, waivers,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) fn diagnose(report: &mut Report, error: cargo_scan::Error) {
    match error {
        cargo_scan::Error::Config(detail) => report.configuration_errors.push(detail),
        cargo_scan::Error::Incomplete(detail) => {
            report.coverage.gaps.push(Diagnostic::parse(&detail))
        }
    }
}

#[derive(Default)]
pub(super) struct Analysis {
    pub usage: BTreeMap<String, unreferenced::Observation>,
    pub usage_ready: bool,
    raw: Vec<Finding>,
    inactive: waivers::ExcludedTargets,
    pub report: Report,
    pub draft: Vec<waivers::Waiver>,
    pub observed_refs: Vec<judge::Reference>,
    pub scenario: String,
}

pub(super) fn analyze(
    root: &Path,
    s: &Selection,
    mut policy: Option<&mut Policy>,
    observe_modules: bool,
) -> Analysis {
    let mut report = Report {
        gating: policy.is_some(),
        ..Default::default()
    };
    report.execution.checked_sha = crate::repository::checked_sha(root);
    report.execution.workspace_prefix = crate::repository::prefix(root);
    if let Some(p) = policy.as_ref() {
        report.rule_ids = p.ids.clone();
    }
    let mut state = Analysis {
        report,
        ..Default::default()
    };
    let r = &mut state.report;

    if let Err(e) = cargo_scan::validate_selection(root, s) {
        diagnose(r, e);
        return state;
    }
    let tc = match Toolchain::discover() {
        Ok(t) => t,
        Err(e) => {
            r.coverage.gaps.push(Diagnostic {
                code: "toolchain_mismatch".into(),
                detail: e,
            });
            return state;
        }
    };
    let target = s.target.as_deref().unwrap_or(&tc.host);
    state.scenario = format!(
        "{};target={};features={};all={};no-default={}",
        s.profile,
        target,
        s.features.join(","),
        s.all_features,
        s.no_default_features
    );
    r.execution.scenario = Some(state.scenario.clone());
    r.execution.compiler = Some(Compiler {
        release: tc.release.clone(),
        commit: tc.commit.clone(),
        host: tc.host.clone(),
    });
    r.execution.configuration = Some(Configuration {
        profile: s.profile.clone(),
        target: target.into(),
        requested_features: s.features.clone(),
        all_features: s.all_features,
        no_default_features: s.no_default_features,
    });
    let raw = &mut state.raw;
    let mut unmatched_limits = Vec::new();
    if let Some(p) = policy.as_ref() {
        let observed =
            policy_checks::inspect(root, s, &tc.host, p.manifest.as_ref(), p.limits.as_ref());
        unmatched_limits = observed.unmatched_limits;
        raw.extend(observed.findings);
        r.coverage
            .gaps
            .extend(observed.gaps.iter().map(|g| Diagnostic::parse(g)));
    }

    let scan = tc
        .check_driver()
        .map_err(|e| cargo_scan::Error::Incomplete(format!("toolchain_mismatch: {e}")))
        .and_then(|()| cargo_scan::scan(root, s, &tc));
    match scan {
        Err(e) => diagnose(r, e),
        Ok(mut scan) => {
            r.coverage
                .gaps
                .extend(scan.gaps.iter().map(|g| Diagnostic::parse(g)));
            r.execution.units = scan.units;
            r.execution.unit_cfg = scan
                .unit_cfg
                .into_iter()
                .map(|(unit, digests)| {
                    use sha2::{Digest, Sha256};
                    // Cargo can report one logical target in multiple compilation roles.
                    // Preserve every distinct configuration behind a stable report key.
                    let value = if digests.len() == 1 {
                        digests
                            .into_iter()
                            .next()
                            .expect("trusted unit has a configuration")
                    } else {
                        format!(
                            "{:x}",
                            Sha256::digest(digests.into_iter().collect::<Vec<_>>().join(","))
                        )
                    };
                    (unit, value)
                })
                .collect();
            r.execution.inputs = scan.inputs;
            use crate::report::INACTIVE_LIMIT;
            r.execution.inactive_items_truncated = scan.inactive_items.len() > INACTIVE_LIMIT;
            r.execution.inactive_items = scan
                .inactive_items
                .into_iter()
                .take(INACTIVE_LIMIT)
                .collect();
            if let Some(p) = policy.as_mut() {
                match tc.target_cfg(target) {
                    Ok(cfg) => {
                        let (skipped, exclusions) = p.apply_target(&cfg);
                        state.inactive = skipped;
                        r.coverage.exclusions = exclusions;
                    }
                    Err(e) => r.coverage.gaps.push(Diagnostic {
                        code: "uncovered_cfg".into(),
                        detail: e,
                    }),
                }
                for file in &p.coverage.required_files {
                    if !r.execution.inputs.iter().any(|i| i.file == *file) {
                        r.coverage.gaps.push(Diagnostic {
                            code: "uncovered_cfg".into(),
                            detail: format!("{file}: no compiler read in {}", state.scenario),
                        });
                    }
                }
                crate::boundaries::link_bindings(&mut scan.refs);
                for rule in &p.unreferenced {
                    let observation = unreferenced::observe(rule, &scan.refs);
                    r.execution
                        .usage_roots
                        .insert(rule.id.clone(), observation.roots.clone());
                    state.usage.insert(rule.id.clone(), observation);
                }
                // Auxiliary visibility edges are not direct references or rule targets.
                let mut findings = p.boundaries.evaluate(&scan.refs);
                scan.refs.retain(|r| !r.is_export());
                raw.extend(judge::direct(
                    &p.forbid,
                    &scan.refs,
                    &mut findings.count_gaps,
                ));
                raw.extend(findings.findings);
                r.coverage
                    .gaps
                    .extend(findings.gaps.iter().map(|g| Diagnostic::parse(g)));
                // Uncertain multiplicity still establishes the existence
                // of a reference for usage and rule health.
                state.usage_ready = r.coverage.gaps.is_empty() && r.configuration_errors.is_empty();
                if state.usage_ready {
                    raw.extend(p.health(&scan.refs, &unmatched_limits));
                }
                r.coverage
                    .gaps
                    .extend(findings.count_gaps.iter().map(|g| Diagnostic::parse(g)));
            }
            if observe_modules {
                state.observed_refs = scan.refs;
            }
        }
    }
    state
}

impl Analysis {
    pub(super) fn complete(&self) -> bool {
        self.report.coverage.gaps.is_empty() && self.report.configuration_errors.is_empty()
    }

    pub(super) fn finalize(
        &mut self,
        p: &Policy,
        name: Option<&str>,
        strict: bool,
        reached: &BTreeMap<String, BTreeSet<unreferenced::ItemKey>>,
    ) {
        if self.scenario.is_empty() {
            return;
        }
        let complete = self.complete();
        let scope = name.unwrap_or(&self.scenario);
        let effective = match waivers::in_scenario(&p.waivers, scope, &self.scenario) {
            Ok(value) => value,
            Err(error) => {
                self.report.configuration_errors.push(error);
                self.report.findings.append(&mut self.raw);
                return;
            }
        };
        for rule in &p.unreferenced {
            if let (Some(observation), Some(global)) =
                (self.usage.get(&rule.id), reached.get(&rule.id))
            {
                self.raw.extend(observation.findings(rule, global));
            }
        }
        if complete {
            self.draft = waivers::draft(&self.raw, scope);
            for w in &mut self.draft {
                if p.waivers.iter().any(|old| {
                    old.scenario == self.scenario && old.rule == w.rule && old.key == w.key
                }) {
                    w.scenario = self.scenario.clone();
                }
            }
        }
        let retirement_known = |id: &str| {
            complete
                && self
                    .usage
                    .get(id)
                    .is_none_or(|o| reached.contains_key(id) && !o.uncertain)
        };
        let w = waivers::apply(
            &effective,
            scope,
            retirement_known,
            strict,
            &self.inactive,
            std::mem::take(&mut self.raw),
        );
        self.report.findings = w.findings;
        self.report.waiver_counts = w.counts;
    }
}
