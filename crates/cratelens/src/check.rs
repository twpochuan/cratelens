use crate::report::{Compiler, Configuration, Diagnostic, Finding, Format, Report};
use crate::{
    cargo_scan, judge,
    launcher::Toolchain,
    policy::{self, Policy},
    policy_checks, waivers,
};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::selection::Selection;

#[derive(Debug)]
struct Options {
    strict: bool,
    format: Format,
    config: Option<PathBuf>,
    selection: Selection,
}

fn options(args: &[OsString]) -> Result<Options, String> {
    let mut format = None;
    let mut strict = false;
    let mut profile = None;
    let mut target = None;
    let mut config = None;
    let mut features = Vec::new();
    let mut all_features = false;
    let mut no_default_features = false;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let flag = flag.to_str().ok_or("invalid option encoding")?;
        let mut value = || {
            args.next()
                .filter(|v| !v.is_empty() && !v.to_string_lossy().starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag {
            "--config" if config.is_none() => config = Some(PathBuf::from(value()?)),
            "--profile" if profile.is_none() => {
                profile = Some(
                    value()?
                        .to_str()
                        .ok_or("invalid profile encoding")?
                        .to_owned(),
                )
            }
            "--target" if target.is_none() => {
                target = Some(
                    value()?
                        .to_str()
                        .ok_or("invalid target encoding")?
                        .to_owned(),
                )
            }
            "--features" => {
                let v = value()?.to_str().ok_or("invalid feature encoding")?;
                let before = features.len();
                features.extend(
                    v.split(|c: char| c == ',' || c.is_whitespace())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
                if features.len() == before {
                    return Err("--features requires a nonempty list".into());
                }
            }
            "--all-features" => all_features = true,
            "--no-default-features" => no_default_features = true,
            "--format" if format.is_none() => {
                format = Some(
                    value()?
                        .to_str()
                        .and_then(Format::parse)
                        .ok_or("unknown report format")?,
                );
            }
            "--strict-waivers" if !strict => strict = true,
            _ => {
                return Err(format!(
                    "unsupported or repeated option {flag}; see cratelens check --help"
                ));
            }
        }
    }
    if all_features && (no_default_features || !features.is_empty()) {
        return Err(
            "--all-features cannot be combined with --features or --no-default-features".into(),
        );
    }
    features.sort();
    features.dedup();
    Ok(Options {
        strict,
        format: format.unwrap_or_default(),
        config,
        selection: Selection {
            profile: profile.unwrap_or_else(|| "dev".into()),
            target,
            features,
            all_features,
            no_default_features,
        },
    })
}

fn diagnose(report: &mut Report, error: cargo_scan::Error) {
    match error {
        cargo_scan::Error::Config(detail) => report.configuration_errors.push(detail),
        cargo_scan::Error::Incomplete(detail) => {
            report.coverage.gaps.push(Diagnostic::parse(&detail))
        }
    }
}

struct Analysis {
    report: Report,
    draft: Vec<waivers::Waiver>,
    observed_refs: Vec<judge::Reference>,
    scenario: String,
}

fn analyze(
    root: &Path,
    options: &Options,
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
        draft: Vec::new(),
        observed_refs: Vec::new(),
        scenario: String::new(),
    };
    let r = &mut state.report;
    let s = &options.selection;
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
    let mut raw = Vec::<Finding>::new();
    if let Some(p) = policy.as_ref() {
        let observed =
            policy_checks::inspect(root, s, &tc.host, p.manifest.as_ref(), p.limits.as_ref());
        raw.extend(observed.findings);
        r.coverage
            .gaps
            .extend(observed.gaps.iter().map(|g| Diagnostic::parse(g)));
    }
    let mut inactive = waivers::ExcludedTargets::new();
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
            r.execution.inputs = scan.inputs;
            if let Some(p) = policy.as_mut() {
                match tc.target_cfg(target) {
                    Ok(cfg) => {
                        let (skipped, exclusions) = p.apply_target(&cfg);
                        inactive = skipped;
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
                raw.extend(judge::direct(&p.forbid, &scan.refs));
                let findings = p.boundaries.evaluate(&scan.refs);
                raw.extend(findings.findings);
                r.coverage
                    .gaps
                    .extend(findings.gaps.iter().map(|g| Diagnostic::parse(g)));
                if r.coverage.gaps.is_empty() {
                    raw.extend(p.health(&scan.refs));
                }
            }
            if observe_modules {
                state.observed_refs = scan.refs;
            }
        }
    }
    if let Some(p) = policy {
        if r.coverage.gaps.is_empty() && r.configuration_errors.is_empty() {
            state.draft = waivers::draft(&raw, &state.scenario);
        }
        let w = waivers::apply(
            &p.waivers,
            &state.scenario,
            r.coverage.gaps.is_empty(),
            options.strict,
            &inactive,
            raw,
        );
        r.findings = w.findings;
        r.waiver_counts = w.counts;
    }
    state
}

fn prepare(opts: &Options) -> Result<(PathBuf, Option<Policy>), cargo_scan::Error> {
    let explicit = opts
        .config
        .as_deref()
        .map(|p| policy::load(p, true))
        .transpose()
        .map_err(cargo_scan::Error::Config)?
        .flatten();
    let root = cargo_scan::workspace_root()
        .map_err(|e| cargo_scan::Error::Incomplete(format!("compile_failed: {e}")))?;
    let p = if opts.config.is_some() {
        explicit
    } else {
        policy::load(&root.join("cratelens.toml"), false).map_err(cargo_scan::Error::Config)?
    };
    Ok((root, p))
}

fn emit(mut r: Report, fmt: Format) -> ExitCode {
    r.finish();
    if let Err(e) = r.write(fmt, io::stdout().lock()) {
        eprintln!("driver_io_error: write report: {e}");
        return ExitCode::from(2);
    }
    ExitCode::from(r.exit_code)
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
            return emit(
                Report {
                    configuration_errors: vec![e],
                    ..Default::default()
                },
                format,
            );
        }
    };
    let report = match prepare(&opts) {
        Ok((root, mut p)) => analyze(&root, &opts, p.as_mut(), false).report,
        Err(e) => {
            let mut r = Report::default();
            diagnose(&mut r, e);
            r
        }
    };
    emit(report, opts.format)
}

pub(crate) fn init(strict_deps: bool) -> ExitCode {
    let opts = options(&[]).expect("default options");
    let (root, mut p) = match prepare(&opts) {
        Ok(input) => input,
        Err(e) => {
            let mut r = Report::default();
            diagnose(&mut r, e);
            r.finish();
            let _ = r.write(Format::Text, io::stderr().lock());
            return ExitCode::from(r.exit_code);
        }
    };
    let fresh = p.is_none();
    let mut analysis = analyze(&root, &opts, p.as_mut(), fresh);
    analysis.report.finish();
    if analysis.report.exit_code > 1 {
        let _ = analysis.report.write(Format::Text, io::stderr().lock());
        return ExitCode::from(analysis.report.exit_code);
    }
    let host = &analysis
        .report
        .execution
        .compiler
        .as_ref()
        .expect("complete analysis has a compiler")
        .host;
    match crate::init::draft(
        &root,
        &opts.selection,
        host,
        p.as_ref().map(|p| p.text.as_str()),
        crate::init::Observation {
            refs: &analysis.observed_refs,
            scenario: &analysis.scenario,
            waivers: &analysis.draft,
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
            eprintln!("driver_io_error: draft policy: {e}");
            ExitCode::from(2)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_contradictory_feature_selection_before_looking_at_the_workspace() {
        for extra in [
            vec!["--no-default-features"],
            vec!["--features", "app/strict"],
        ] {
            let args = ["--all-features"]
                .into_iter()
                .chain(extra)
                .map(OsString::from)
                .collect::<Vec<_>>();
            assert!(options(&args).is_err());
        }
    }
}
