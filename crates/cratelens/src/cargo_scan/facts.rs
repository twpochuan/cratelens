use super::build::{Artifact, Build, Package};
use super::unit::{Pool, Unit, load, trusted_inputs};
use crate::judge::Reference;
use crate::launcher::Toolchain;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
pub(crate) struct Scan {
    pub unit_cfg: BTreeMap<String, BTreeSet<String>>,
    pub inputs: Vec<crate::report::Input>,
    pub inactive_items: BTreeSet<crate::report::InactiveItem>,
    pub refs: Vec<Reference>,
    pub gaps: Vec<String>,
    pub units: Vec<String>,
}

// Cargo publishes both hash-suffixed intermediates and unhashed final output names.
// For a build script the hash occurs in its parent build directory.
fn suffix(name: &str) -> Option<&str> {
    let start = name.rfind('-')?;
    let hash = &name[start + 1..];
    (hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(&name[start..])
}

fn checked_output(
    artifact: &Artifact,
    build_dir: &Path,
    triple: &str,
) -> Result<(Option<String>, bool), String> {
    let mut hashes = BTreeSet::new();
    let mut roles = BTreeSet::new();
    for output in &artifact.filenames {
        let file = crate::workspace_paths::canonical(output)
            .map_err(|e| format!("missing Cargo artifact: {e}"))?;
        let relative = file
            .strip_prefix(build_dir)
            .map_err(|_| "Cargo artifact outside isolated build directory")?;
        roles.insert(relative.iter().next().is_some_and(|part| part == triple));
        if let Some(hash) = relative
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(suffix)
        {
            hashes.insert(hash.to_owned());
        } else if artifact
            .target
            .kind
            .iter()
            .any(|kind| kind == "custom-build")
            && let Some(hash) = relative
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .and_then(suffix)
        {
            hashes.insert(hash.to_owned());
        }
    }
    if hashes.len() > 1 || roles.len() != 1 {
        return Err("inconsistent Cargo artifact outputs".into());
    }
    Ok((
        hashes.pop_first(),
        roles.pop_first().expect("checked output role"),
    ))
}

fn take_unit(
    pool: &mut Pool,
    art: &Artifact,
    package: &Package,
    build_dir: &Path,
    triple: &str,
) -> Result<Unit, String> {
    let package_dir = crate::workspace_paths::canonical(
        package
            .manifest_path
            .parent()
            .ok_or("invalid package manifest path")?,
    )
    .map_err(|e| e.to_string())?;
    let src = crate::workspace_paths::canonical(&art.target.src_path).map_err(|e| e.to_string())?;
    let crate_name = art.target.name.replace('-', "_");
    let (hash, target_role) = checked_output(art, build_dir, triple)?;
    let units = pool
        .get_mut(&(package_dir, src, crate_name))
        .ok_or("missing workspace fact")?;
    let candidates: Vec<_> = units
        .iter()
        .enumerate()
        .filter(|(_, unit)| {
            let mode_matches = hash
                .as_ref()
                .map_or(unit.test == art.profile.test, |h| &unit.extra_filename == h);
            mode_matches
                && (!unit.test || art.profile.test)
                && unit.target_triple.as_deref() == target_role.then_some(triple)
        })
        .map(|(index, _)| index)
        .collect();
    match candidates.as_slice() {
        [index] => Ok(units.swap_remove(*index)),
        [] => Err("missing workspace fact for this compilation".into()),
        _ => Err("ambiguous workspace facts for this compilation".into()),
    }
}

fn valid_reference(r: &Reference) -> bool {
    (!matches!(r.kind.as_str(), "definition" | "module") || r.usage.is_some())
        && !r.unit.is_empty()
        && !r.target_unit.is_empty()
        && r.line > 0
        && r.column > 0
        && !r.source.is_empty()
        && !r.target.is_empty()
        && !r.kind.is_empty()
        && !r.file.contains('\\')
        && !r
            .file
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
        && r.file.as_bytes().get(1..3) != Some(b":/")
}

// Keep Cargo names separate from punctuation in portable evidence keys.
fn escape(name: &str) -> String {
    name.replace('%', "%25")
        .replace('/', "%2F")
        .replace(':', "%3A")
        .replace('[', "%5B")
        .replace(']', "%5D")
}

pub(super) fn reconcile(
    build: Build,
    packages: &BTreeMap<String, Package>,
    directory: &Path,
    build_dir: &Path,
    triple: &str,
    tc: &Toolchain,
    root: &Path,
) -> Scan {
    let mut scan = Scan {
        gaps: build.gaps,
        ..Default::default()
    };
    let mut pool = load(directory, tc, &mut scan.gaps);
    let build_dir =
        crate::workspace_paths::canonical(build_dir).unwrap_or_else(|_| build_dir.to_owned());
    let mut seen = BTreeSet::new();
    let mut active_features = BTreeMap::<&str, BTreeSet<&str>>::new();
    let mut owners = BTreeMap::<String, std::rc::Rc<str>>::new();
    let mut observations = Vec::new();
    let mut ambiguous = BTreeMap::<u64, String>::new();
    for artifact in &build.artifacts {
        let Some(package) = packages.get(&artifact.package_id) else {
            continue;
        };
        let target = &artifact.target;
        let label = format!(
            "{}::{} [{}{}] features={}",
            package.name,
            target.name,
            target.kind.join(","),
            if artifact.profile.test { "/test" } else { "" },
            artifact.features.join(",")
        );
        seen.insert((
            package.id.as_str(),
            target.src_path.as_path(),
            target.name.as_str(),
            target.kind.as_slice(),
        ));
        active_features
            .entry(&package.id)
            .or_default()
            .extend(artifact.features.iter().map(String::as_str));
        match take_unit(&mut pool, artifact, package, &build_dir, triple) {
            Ok(mut unit) => {
                let public_library = !artifact.profile.test
                    && package
                        .publish
                        .as_ref()
                        .is_none_or(|registries| !registries.is_empty())
                    && target.kind.iter().any(|kind| {
                        matches!(
                            kind.as_str(),
                            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
                        )
                    });
                let normalized = unit.refs.iter_mut().all(|r| {
                    r.publishable_api = public_library;
                    r.test_unit = artifact.profile.test;
                    if let Some(path) = crate::workspace_paths::reported(&r.file) {
                        r.file = path;
                        true
                    } else {
                        false
                    }
                });
                match trusted_inputs(&unit, root, &build_dir) {
                    Ok(inputs) => {
                        unit.sample_inactive(&inputs, &label, &mut scan.inactive_items);
                        scan.inputs.extend(inputs);
                    }
                    Err(reason) => {
                        scan.gaps
                            .push(format!("driver_io_error: {label}: {reason}"));
                        scan.units.push(label);
                        continue;
                    }
                }
                scan.unit_cfg
                    .entry(label.clone())
                    .or_default()
                    .insert(unit.cfg_digest);
                if unit.unattributed_references != 0 {
                    let example = unit
                        .unmatched_macro
                        .as_ref()
                        .and_then(|(file, line, column)| {
                            let path = crate::workspace_paths::reported(file)?;
                            Some(format!(" (macro at {path}:{line}:{column})"))
                        })
                        .unwrap_or_default();
                    scan.gaps.push(format!(
                        "driver_io_error: {label}: {} direct references could not be resolved or attributed to a workspace location{example}",
                        unit.unattributed_references
                    ));
                }
                if normalized && unit.refs.iter().all(valid_reference) {
                    for template in unit.ambiguous_templates {
                        let name = ambiguous.entry(template).or_default();
                        if name.is_empty() || label < *name {
                            name.clone_from(&label);
                        }
                    }
                    // Test harnesses and normal builds of the same Cargo
                    // target share approvals. Sibling targets never do.
                    if let Some(first) = unit.refs.first() {
                        let logical = format!(
                            "{}/{}/{}",
                            escape(&package.name),
                            target.kind.join(","),
                            escape(&target.name)
                        );
                        if owners.get(&first.unit).is_some_and(|old| **old != logical)
                            || unit.refs.iter().any(|r| r.unit != first.unit)
                        {
                            scan.gaps.push(format!(
                                "driver_io_error: {label}: ambiguous Cargo target identity"
                            ));
                            continue;
                        }
                        owners.insert(first.unit.clone(), logical.into());
                    }
                    let start = scan.refs.len();
                    scan.refs.extend(unit.refs);
                    observations.push((start..scan.refs.len(), label.clone()));
                } else {
                    scan.gaps.push(format!(
                        "driver_io_error: {label}: invalid location or identity in workspace facts"
                    ));
                }
            }
            Err(reason) => scan
                .gaps
                .push(format!("driver_io_error: {label}: {reason}")),
        }
        scan.units.push(label);
    }
    for r in &mut scan.refs {
        r.source_key.qualify(&owners);
        r.target_key.qualify(&owners);
        r.origin_key.qualify(&owners);
        r.owner = owners.get(&r.unit).cloned();
        r.target_owner = owners.get(&r.target_unit).cloned();
        r.origin_owner = r
            .origin_unit
            .as_ref()
            .and_then(|unit| owners.get(unit))
            .cloned();
    }
    super::occurrences::reconcile(&mut scan.refs, &mut scan.gaps, observations, ambiguous);
    if pool.values().any(|units| !units.is_empty()) {
        scan.gaps.push(
            "driver_io_error: workspace facts do not match the current Cargo artifacts".into(),
        );
    }
    if build.finished == Some(true) {
        for p in packages.values() {
            for target in &p.targets {
                let selected = target.required_features.iter().all(|feature| {
                    active_features
                        .get(p.id.as_str())
                        .is_some_and(|features| features.contains(feature.as_str()))
                });
                if selected
                    && !seen.contains(&(
                        p.id.as_str(),
                        target.src_path.as_path(),
                        target.name.as_str(),
                        target.kind.as_slice(),
                    ))
                {
                    scan.gaps.push(format!(
                        "uncovered_cfg: no Cargo artifact for {}::{}",
                        p.name, target.name
                    ));
                }
            }
        }
        if seen.is_empty() {
            scan.gaps
                .push("uncovered_cfg: no workspace compilation units in this configuration".into());
        }
    }
    scan.inputs.sort();
    scan.inputs.dedup();
    scan.gaps.sort();
    scan.gaps.dedup();
    scan.units.sort();
    scan.units.dedup();
    scan
}
