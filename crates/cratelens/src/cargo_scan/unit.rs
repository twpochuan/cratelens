use crate::judge::Reference;
use crate::launcher::Toolchain;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
pub(super) struct Unit {
    reads: BTreeMap<PathBuf, String>,
    pub(super) cfg_digest: String,
    package_dir: PathBuf,
    src: PathBuf,
    crate_name: String,
    pub(super) test: bool,
    pub(super) extra_filename: String,
    pub(super) target_triple: Option<String>,
    compiler_id: String,
    host: String,
    pub(super) ambiguous_templates: BTreeSet<u64>,
    pub(super) unattributed_references: usize,
    pub(super) api_gap: Option<String>,
    pub(super) default_inputs: BTreeMap<String, Vec<(u64, bool)>>,
    inactive_items: Vec<(String, usize, usize, String)>,
    pub(super) unmatched_macro: Option<(String, usize, usize)>,
    pub(super) refs: Vec<Reference>,
    pub(super) dependencies: BTreeMap<String, Vec<PathBuf>>,
}

impl Unit {
    pub(super) fn sample_inactive(
        &self,
        inputs: &[crate::report::Input],
        label: &str,
        samples: &mut BTreeSet<crate::report::InactiveItem>,
    ) {
        let files: BTreeSet<_> = inputs.iter().map(|i| i.file.as_str()).collect();
        for (path, line, column, condition) in &self.inactive_items {
            let Some(file) = crate::workspace_paths::reported(path) else {
                continue;
            };
            if !files.contains(file.as_str()) || *line == 0 || *column == 0 {
                continue;
            }
            samples.insert(crate::report::InactiveItem {
                file,
                line: *line,
                column: *column,
                unit: label.to_owned(),
                condition: match condition.as_str() {
                    "windows" | "unix" | "test" | "feature" | "debug_assertions" => {
                        condition.clone()
                    }
                    _ => "other".into(),
                },
            });
            // Keep one extra distinct sample to detect truncation across units.
            if samples.len() > crate::report::INACTIVE_LIMIT + 1 {
                samples.pop_last();
            }
        }
    }
}

type Source = (PathBuf, PathBuf, String);
pub(super) type Pool = BTreeMap<Source, Vec<Unit>>;

pub(super) fn load(directory: &Path, tc: &Toolchain, gaps: &mut Vec<String>) -> Pool {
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

fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn trusted_inputs(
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
            ambiguous_templates: BTreeSet::new(),
            unattributed_references: 0,
            api_gap: None,
            default_inputs: BTreeMap::new(),
            inactive_items: Vec::new(),
            unmatched_macro: None,
            dependencies: BTreeMap::new(),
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
