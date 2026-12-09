use crate::{cargo_scan, judge, launcher::Toolchain, policy};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug)]
pub(crate) struct Selection {
    pub profile: String,
    pub target: Option<String>,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
}

#[derive(Debug)]
struct Options {
    config: Option<PathBuf>,
    selection: Selection,
}

fn options(args: &[OsString]) -> Result<Options, String> {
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
            "--format" if value()? == "text" => {}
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

fn reject(verdict: &str, message: String, code: u8) -> ExitCode {
    println!("{verdict}\n{message}");
    ExitCode::from(code)
}

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    let opts = match options(args) {
        Ok(o) => o,
        Err(e) => return reject("CONFIG_ERROR", e, 3),
    };
    // An explicit configuration must be validated even if Cargo or the driver is unavailable.
    let explicit = match opts
        .config
        .as_deref()
        .map(|p| policy::load(p, true))
        .transpose()
    {
        Ok(policy) => policy.flatten(),
        Err(e) => return reject("CONFIG_ERROR", e, 3),
    };
    let root = match cargo_scan::workspace_root() {
        Ok(root) => root,
        Err(e) => return reject("INCOMPLETE", format!("compile_failed: {e}"), 2),
    };
    let rules = if opts.config.is_some() {
        explicit
    } else {
        match policy::load(&root.join(Path::new("cratelens.toml")), false) {
            Ok(policy) => policy,
            Err(e) => return reject("CONFIG_ERROR", e, 3),
        }
    };
    match cargo_scan::validate_selection(&root, &opts.selection) {
        Ok(()) => {}
        Err(cargo_scan::Error::Config(e)) => return reject("CONFIG_ERROR", e, 3),
        Err(cargo_scan::Error::Incomplete(e)) => return reject("INCOMPLETE", e, 2),
    }
    let toolchain = match Toolchain::discover().and_then(|toolchain| {
        toolchain.check_driver()?;
        Ok(toolchain)
    }) {
        Ok(toolchain) => toolchain,
        Err(e) => return reject("INCOMPLETE", format!("toolchain_mismatch: {e}"), 2),
    };
    let scan = match cargo_scan::scan(&root, &opts.selection, &toolchain) {
        Ok(scan) => scan,
        Err(cargo_scan::Error::Config(e)) => return reject("CONFIG_ERROR", e, 3),
        Err(cargo_scan::Error::Incomplete(e)) => return reject("INCOMPLETE", e, 2),
    };
    let decision = judge::judge(rules.as_deref(), &scan.refs, !scan.gaps.is_empty());
    println!("{}", decision.verdict);
    println!(
        "configuration profile={} target={} features={} all_features={} no_default_features={}",
        opts.selection.profile,
        opts.selection.target.as_ref().unwrap_or(&toolchain.host),
        opts.selection.features.join(","),
        opts.selection.all_features,
        opts.selection.no_default_features
    );
    for unit in &scan.units {
        println!("unit {unit}");
    }
    for gap in &scan.gaps {
        println!("{gap}");
    }
    for hit in decision.findings {
        println!(
            "{}:{}:{} [{}] {} -> {} ({}) {}",
            hit.file, hit.line, hit.column, hit.rule, hit.source, hit.target, hit.kind, hit.reason
        );
    }
    ExitCode::from(decision.exit)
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
