mod analysis;
mod options;

use crate::{
    cargo_scan,
    policy::{self, Policy},
    report::{Format, Report},
    selection::Selection,
};
use analysis::{Analysis, analyze, diagnose};
use options::{Options, options};
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

fn prepare(opts: &Options, policy: &mut Option<Policy>) -> Result<PathBuf, cargo_scan::Error> {
    if let Some(path) = &opts.config {
        *policy = policy::load(path, true).map_err(cargo_scan::Error::Config)?;
    }
    let root = cargo_scan::workspace_root()
        .map_err(|e| cargo_scan::Error::Incomplete(format!("compile_failed: {e}")))?;
    if opts.config.is_none() {
        *policy =
            policy::load(&root.join("cratelens.toml"), false).map_err(cargo_scan::Error::Config)?;
    }
    Ok(root)
}

fn save_reports(r: &Report, dir: &Path) -> Result<(), String> {
    use io::Write;
    std::fs::create_dir_all(dir).map_err(|e| format!("create --report-dir: {e}"))?;
    // Save the automation input last. Callers must still use a fresh
    // directory and verify the process result before reading the files.
    for (name, format) in [
        ("cratelens.md", Format::Markdown),
        ("cratelens.sarif", Format::Sarif),
        ("cratelens.json", Format::Json),
    ] {
        let save = || -> io::Result<()> {
            let mut output = io::BufWriter::new(std::fs::File::create(dir.join(name))?);
            r.write(format, &mut output)?;
            output.flush()
        };
        save().map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(())
}

fn emit(mut r: Report, fmt: Format, directory: Option<&Path>) -> ExitCode {
    r.finish();
    if let Some(dir) = directory
        && let Err(error) = save_reports(&r, dir)
    {
        let detail = format!("{error}. Discard the bundle and retry with a fresh --report-dir.");
        eprintln!("driver_io_error: {detail}");
        r.coverage.gaps.push(crate::report::Diagnostic {
            code: "driver_io_error".into(),
            detail,
        });
        r.coverage.usage_only_gap = false;
        // The comparison contains the verdict before the delivery failure.
        r.comparison = None;
        r.finish();
    }
    if let Err(e) = r.write(fmt, io::stdout().lock()) {
        eprintln!("driver_io_error: write report: {e}");
        return ExitCode::from(r.exit_code.max(2));
    }
    ExitCode::from(r.exit_code)
}

struct SelectedRun {
    name: Option<String>,
    selection: Selection,
    analysis: Analysis,
}

fn analyze_selected(
    root: &Path,
    opts: &Options,
    policy: Option<&Policy>,
    observe_modules: bool,
) -> Result<Vec<SelectedRun>, String> {
    let mut selected = Vec::new();
    if !opts.explicit_selection
        && let Some(p) = policy
        && !p.scenarios.is_empty()
    {
        for name in &opts.scenarios {
            if !p.scenarios.contains_key(name) {
                return Err(format!("unknown scenario {name}"));
            }
        }
        for (name, selection) in &p.scenarios {
            if opts.scenarios.is_empty() || opts.scenarios.contains(name) {
                selected.push((Some(name.clone()), selection.clone()));
            }
        }
    } else if opts.scenarios.is_empty() {
        selected.push((None, opts.selection.clone()));
    } else {
        return Err(format!("unknown scenario {}", opts.scenarios.join(", ")));
    }
    let mut runs = Vec::new();
    for (name, selection) in selected {
        let mut scoped = policy.cloned();
        let analysis = analyze(root, &selection, scoped.as_mut(), observe_modules);
        runs.push(SelectedRun {
            name,
            selection,
            analysis,
        });
    }
    if let Some(p) = policy {
        let mut missing_usage = Vec::new();
        if !p.unreferenced.is_empty() {
            for name in p.scenarios.keys() {
                if !runs.iter().any(|run| run.name.as_ref() == Some(name)) {
                    missing_usage.push(format!(
                        "unreferenced requires the omitted scenario {name} to establish absence"
                    ));
                }
            }
        }
        let usage_ready =
            missing_usage.is_empty() && runs.iter().all(|run| run.analysis.usage_ready);
        let mut reached = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
        if usage_ready {
            for run in &runs {
                for (id, observation) in &run.analysis.usage {
                    reached
                        .entry(id.clone())
                        .or_default()
                        .extend(observation.reached.iter().cloned());
                }
            }
            for rule in &p.unreferenced {
                missing_usage.extend(crate::unreferenced::Observation::reconcile(
                    runs.iter_mut()
                        .filter_map(|run| run.analysis.usage.get_mut(&rule.id)),
                    &rule.id,
                    &reached[&rule.id],
                ));
                for selector in &rule.roots {
                    if !runs
                        .iter()
                        .filter_map(|run| run.analysis.usage.get(&rule.id))
                        .any(|observation| observation.contains_root(selector))
                    {
                        reached.remove(&rule.id);
                        missing_usage.push(format!(
                            "{}: no required scenario contains explicit root {selector}",
                            rule.id
                        ));
                    }
                }
            }
        }
        for run in &mut runs {
            run.analysis
                .finalize(p, run.name.as_deref(), opts.strict, &reached);
            // Missing roots or sibling builds affect proofs of absence.
            // Keep direct checks comparable on otherwise complete builds.
            if !missing_usage.is_empty() {
                run.analysis.report.coverage.usage_only_gap = run.analysis.complete();
                run.analysis
                    .report
                    .coverage
                    .gaps
                    .extend(
                        missing_usage
                            .iter()
                            .map(|detail| crate::report::Diagnostic {
                                code: "uncovered_cfg".into(),
                                detail: detail.clone(),
                            }),
                    );
            }
        }
    }
    Ok(runs)
}

fn config_error(error: String) -> Report {
    Report {
        configuration_errors: vec![error],
        ..Report::default()
    }
}

fn summary(runs: Vec<SelectedRun>) -> Report {
    let mut report = Report::default();
    for run in runs {
        match run.name {
            Some(name) => report.add_scenario(name, run.analysis.report),
            None => return run.analysis.report,
        }
    }
    report.finish_named_counts();
    report
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let opts = match options(args) {
        Ok(v) => v,
        Err(e) => {
            let format = args
                .windows(2)
                .find(|pair| pair[0] == "--format")
                .and_then(|p| p[1].to_str())
                .and_then(Format::parse)
                .unwrap_or_default();
            return emit(config_error(e), format, None);
        }
    };
    let mut policy = None;
    let mut report = match prepare(&opts, &mut policy) {
        Ok(root) => analyze_selected(&root, &opts, policy.as_ref(), false)
            .map(summary)
            .unwrap_or_else(config_error),
        Err(e) => {
            let mut r = Report::default();
            diagnose(&mut r, e);
            r
        }
    };
    // A valid policy can precede a failed workspace or scenario selection.
    // Report it as loaded without inventing a completed execution.
    if let Some(policy) = policy {
        if !policy.boundaries.public_api_forbid.is_empty() {
            report.analysis_scope.push_str(" Public API checks follow visible declarations and known public type paths. Downstream inference can make other implementations usable.");
        }
        report.policy_snapshot = Some(crate::snapshot::capture(&policy));
        report.gating = true;
        report.rule_ids = policy.ids;
    }
    if report.execution.checked_sha.is_none() {
        // A failed policy load can still be attributed to the checked Git revision.
        report.execution.checked_sha = crate::repository::checked_sha(Path::new("."));
    }
    if let Some(path) = &opts.base {
        report.finish();
        let expected = opts
            .base_sha
            .or_else(|| std::env::var("CRATELENS_BASE_SHA").ok());
        let compare = || {
            let base = crate::diff::read_report(path)?;
            let head = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            crate::compare::changes(&base, &head, expected.as_deref())
        };
        match compare() {
            Ok(changes) => report.comparison = Some(changes),
            Err(error) => report
                .configuration_errors
                .push(format!("base comparison: {error}")),
        }
    }
    emit(report, opts.format, opts.report_dir.as_deref())
}

pub(crate) fn init(strict_deps: bool) -> ExitCode {
    let opts = options(&[]).expect("default options");
    let mut p = None;
    let root = match prepare(&opts, &mut p) {
        Ok(input) => input,
        Err(e) => {
            let mut r = Report::default();
            diagnose(&mut r, e);
            r.finish();
            let _ = r.write(Format::Text, io::stderr().lock());
            return ExitCode::from(r.exit_code);
        }
    };
    let mut runs = match analyze_selected(&root, &opts, p.as_ref(), p.is_none()) {
        Ok(runs) => runs,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(3);
        }
    };
    for run in &mut runs {
        run.analysis.report.finish();
    }
    if runs.iter().any(|run| run.analysis.report.exit_code > 1) {
        let mut report = summary(runs);
        report.finish();
        let _ = report.write(Format::Text, io::stderr().lock());
        return ExitCode::from(report.exit_code);
    }
    let first = &runs[0];
    let host = &first
        .analysis
        .report
        .execution
        .compiler
        .as_ref()
        .expect("complete analysis has a compiler")
        .host;
    let waivers: Vec<_> = runs
        .iter()
        .flat_map(|r| r.analysis.draft.iter().cloned())
        .collect();
    match crate::init::draft(
        &root,
        &first.selection,
        host,
        p.as_ref().map(|p| p.text.as_str()),
        crate::init::Observation {
            refs: &first.analysis.observed_refs,
            scenario: &first.analysis.scenario,
            waivers: &waivers,
        },
        strict_deps,
    ) {
        Ok(text) => {
            use std::io::Write;
            match io::stdout().lock().write_all(text.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("driver_io_error: write draft: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Err(e) => {
            let detail = e.strip_prefix("driver_io_error: ").unwrap_or(&e);
            eprintln!("INCOMPLETE\ndriver_io_error: draft policy: {detail}");
            ExitCode::from(2)
        }
    }
}
