use crate::{report::Format, selection::Selection};
use std::{ffi::OsString, path::PathBuf};

#[derive(Debug)]
pub(super) struct Options {
    pub scenarios: Vec<String>,
    pub explicit_selection: bool,
    pub report_dir: Option<PathBuf>,
    pub base: Option<PathBuf>,
    pub base_sha: Option<String>,
    pub strict: bool,
    pub format: Format,
    pub config: Option<PathBuf>,
    pub selection: Selection,
}

pub(super) fn options(args: &[OsString]) -> Result<Options, String> {
    let mut format = None;
    let mut scenarios = Vec::new();
    let mut report_dir = None;
    let mut base = None;
    let mut base_sha = None;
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
            "--scenario" => {
                let name = value()?
                    .to_str()
                    .ok_or("invalid scenario encoding")?
                    .to_owned();
                if scenarios.contains(&name) {
                    return Err(format!("duplicate scenario {name}"));
                }
                scenarios.push(name);
            }
            "--report-dir" if report_dir.is_none() => report_dir = Some(PathBuf::from(value()?)),
            "--base" if base.is_none() => base = Some(PathBuf::from(value()?)),
            "--base-sha" if base_sha.is_none() => {
                base_sha = Some(
                    value()?
                        .to_str()
                        .ok_or("invalid base SHA encoding")?
                        .to_owned(),
                )
            }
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
    let explicit_selection = profile.is_some()
        || target.is_some()
        || !features.is_empty()
        || all_features
        || no_default_features;
    if !scenarios.is_empty() && explicit_selection {
        return Err(
            "--scenario cannot be combined with explicit profile, target or feature options".into(),
        );
    }
    if base_sha.is_some() && base.is_none() {
        return Err("--base-sha requires --base".into());
    }
    scenarios.sort();
    let mut selection = Selection {
        profile: profile.unwrap_or_else(|| "dev".into()),
        target,
        features,
        all_features,
        no_default_features,
    };
    selection.normalize()?;
    Ok(Options {
        strict,
        format: format.unwrap_or_default(),
        config,
        selection,
        scenarios,
        explicit_selection,
        report_dir,
        base,
        base_sha,
    })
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
