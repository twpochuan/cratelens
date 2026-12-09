use super::build::{Artifact, Build, Package};
use crate::judge::Reference;
use crate::launcher::Toolchain;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub(crate) struct Scan {
    pub unit_cfg: BTreeMap<String, BTreeSet<String>>,
    pub inputs: Vec<crate::report::Input>,
    pub refs: Vec<Reference>,
    pub gaps: Vec<String>,
    pub units: Vec<String>,
}

#[derive(Deserialize)]
struct Unit {
    reads: BTreeMap<PathBuf, String>,
    cfg_digest: String,
    package_dir: PathBuf,
    src: PathBuf,
    crate_name: String,
    test: bool,
    extra_filename: String,
    target_triple: Option<String>,
    compiler_id: String,
    host: String,
    unattributed_references: usize,
    refs: Vec<Reference>,
}

type Source = (PathBuf, PathBuf, String);
type Pool = BTreeMap<Source, Vec<Unit>>;

fn load(directory: &Path, tc: &Toolchain, gaps: &mut Vec<String>) -> Pool {
    let mut pool = Pool::new();
    let units = match fs::read_dir(directory) {
        Ok(units) => units,
        Err(e) => {
            gaps.push(format!("driver_io_error: read compiler facts: {e}"));
            return pool;
        }
    };
    for entry in units {
        let read = entry.and_then(|entry| {
            if !entry.file_type()?.is_file()
                || entry.path().extension().is_none_or(|ext| ext != "json")
            {
                return Err(io::Error::other("unfinished or unexpected compiler fact"));
            }
            let input = io::BufReader::new(fs::File::open(entry.path())?);
            serde_json::from_reader::<_, Unit>(input).map_err(io::Error::other)
        });
        match read {
            Ok(unit) if unit.compiler_id == tc.commit && unit.host == tc.host => {
                let key = (
                    unit.package_dir.clone(),
                    unit.src.clone(),
                    unit.crate_name.clone(),
                );
                pool.entry(key).or_default().push(unit);
            }
            Ok(_) => gaps.push("driver_io_error: fact has incompatible compiler identity".into()),
            Err(e) => gaps.push(format!(
                "driver_io_error: invalid or unreadable compiler fact: {e}"
            )),
        }
    }
    pool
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

fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn trusted_inputs(
    unit: &Unit,
    root: &Path,
    build: &Path,
) -> Result<Vec<crate::report::Input>, String> {
    use sha2::{Digest, Sha256};
    if !valid_digest(&unit.cfg_digest) {
        return Err("invalid compiler configuration digest".into());
    }
    let mut includes_crate_root = false;
    let mut inputs = Vec::new();
    for (original, expected) in &unit.reads {
        if !original.is_absolute() || !valid_digest(expected) {
            return Err("invalid compiler input identity".into());
        }
        let canonical = crate::workspace_paths::canonical(original)
            .map_err(|_| "cannot locate a compiler input")?;
        includes_crate_root |= canonical == unit.src;
        let label = crate::workspace_paths::relative(root, &canonical)
            .or_else(|| expected_input_label(&canonical, build, expected))
            .ok_or("unrepresentable compiler input path")?;
        let mut file =
            fs::File::open(original).map_err(|e| format!("read compiler input {label}: {e}"))?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(format!("compiler input {label} is not a regular file"));
        }
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash).map_err(|e| format!("hash compiler input {label}: {e}"))?;
        if format!("{:x}", hash.finalize()) != *expected {
            return Err(format!("compiler input {label} changed since compilation"));
        }
        inputs.push(crate::report::Input {
            file: label,
            sha256: expected.clone(),
        });
    }
    if !includes_crate_root {
        return Err("unit is missing its crate-root read evidence".into());
    }
    Ok(inputs)
}

fn expected_input_label(path: &Path, build: &Path, digest: &str) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    // Cargo places generated sources in build/<package>-<hash>/out. Avoid
    // publishing the runner checkout or ephemeral target directory in reports.
    if let Ok(relative) = path.strip_prefix(build) {
        let parts: Vec<_> = relative.iter().collect();
        if let Some(i) = parts
            .windows(3)
            .position(|w| w[0] == "build" && w[2] == "out")
        {
            let package = parts[i + 1].to_str()?.rsplit_once('-')?.0;
            let tail: PathBuf = parts[i + 3..].iter().collect();
            return Some(format!(
                "@generated/{package}/{}",
                crate::workspace_paths::portable(&tail)?
            ));
        }
    }
    Some(format!("@external/{digest}/{name}"))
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
                    if let Some(path) = crate::workspace_paths::reported(&r.file) {
                        r.file = path;
                        true
                    } else {
                        false
                    }
                });
                match trusted_inputs(&unit, root, &build_dir) {
                    Ok(inputs) => scan.inputs.extend(inputs),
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
                    scan.gaps.push(format!(
                        "driver_io_error: {label}: {} direct references could not be resolved or attributed to a workspace location",
                        unit.unattributed_references
                    ));
                }
                if normalized && unit.refs.iter().all(valid_reference) {
                    scan.refs.extend(unit.refs);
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

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn crate_root_and_every_input_bind_the_unit_to_the_bytes_read() {
        let run = super::super::invocation::RunDir::create().unwrap();
        let root = run.0.join("checkout");
        let build = run.0.join("target");
        fs::create_dir(&root).unwrap();
        let src = root.join("lib.rs");
        let generated = build.join("debug/build/fixture-1a2b3c/out/bytes.dat");
        fs::create_dir_all(generated.parent().unwrap()).unwrap();
        fs::write(&src, b"pub fn clean() {}\r\n").unwrap();
        fs::write(&generated, [0, 255, 13, 10]).unwrap();
        let mut unit = Unit {
            reads: BTreeMap::new(),
            cfg_digest: "0".repeat(64),
            package_dir: root.clone(),
            src: crate::workspace_paths::canonical(&src).unwrap(),
            crate_name: "fixture".into(),
            test: false,
            extra_filename: String::new(),
            target_triple: None,
            compiler_id: "test".into(),
            host: "test".into(),
            unattributed_references: 0,
            refs: vec![],
        };
        assert!(trusted_inputs(&unit, &root, &build).is_err());
        for p in [&src, &generated] {
            unit.reads.insert(
                p.clone(),
                format!("{:x}", Sha256::digest(fs::read(p).unwrap())),
            );
        }
        let inputs = trusted_inputs(
            &unit,
            &root,
            &crate::workspace_paths::canonical(&build).unwrap(),
        )
        .unwrap();
        assert!(inputs.iter().any(|i| i.file == "lib.rs"));
        assert!(
            inputs
                .iter()
                .any(|i| i.file == "@generated/fixture/bytes.dat")
        );
        fs::write(&generated, [0, 255, 10]).unwrap();
        assert!(
            trusted_inputs(
                &unit,
                &root,
                &crate::workspace_paths::canonical(&build).unwrap()
            )
            .unwrap_err()
            .contains("changed since compilation")
        );
    }
}
