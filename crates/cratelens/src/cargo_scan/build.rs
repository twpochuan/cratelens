use super::diagnostic::{Diagnostic, cargo_failure};
use super::invocation::{
    Error, RunDir, cargo, missing_lock_message, selection_error, workspace_check,
};
use crate::{launcher::Toolchain, selection::Selection};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
};

#[derive(Deserialize)]
pub(super) struct Target {
    pub(super) name: String,
    pub(super) kind: Vec<String>,
    pub(super) src_path: PathBuf,
    #[serde(default, rename = "required-features")]
    pub(super) required_features: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct Package {
    pub(super) publish: Option<Vec<String>>,
    pub(super) id: String,
    pub(super) name: String,
    pub(super) manifest_path: PathBuf,
    pub(super) targets: Vec<Target>,
}

pub(super) fn packages(root: &Path) -> Result<BTreeMap<String, Package>, Error> {
    #[derive(Deserialize)]
    struct Metadata {
        packages: Vec<Package>,
        workspace_members: BTreeSet<String>,
    }
    let output = cargo()
        .current_dir(root)
        .args(["metadata", "--format-version=1", "--no-deps", "--locked"])
        .output()
        .map_err(|e| Error::Incomplete(format!("compile_failed: cargo metadata: {e}")))?;
    if !output.status.success() {
        return Err(Error::Incomplete(format!(
            "compile_failed: cargo metadata: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let metadata: Metadata = serde_json::from_slice(&output.stdout)
        .map_err(|e| Error::Incomplete(format!("driver_io_error: invalid Cargo metadata: {e}")))?;
    let members: BTreeMap<_, _> = metadata
        .packages
        .into_iter()
        .filter(|p| metadata.workspace_members.contains(&p.id))
        .map(|p| (p.id.clone(), p))
        .collect();
    if members.is_empty() || members.len() != metadata.workspace_members.len() {
        return Err(Error::Incomplete(
            "uncovered_cfg: incomplete Cargo workspace membership".into(),
        ));
    }
    Ok(members)
}

#[derive(Deserialize)]
pub(super) struct Artifact {
    pub(super) package_id: String,
    pub(super) manifest_path: PathBuf,
    pub(super) target: Target,
    pub(super) profile: Profile,
    pub(super) features: Vec<String>,
    pub(super) filenames: Vec<PathBuf>,
}
#[derive(Deserialize)]
pub(super) struct Profile {
    pub(super) test: bool,
}

#[derive(Deserialize)]
#[serde(tag = "reason")]
enum Message {
    #[serde(rename = "compiler-artifact")]
    Artifact(Artifact),
    #[serde(rename = "compiler-message")]
    Diagnostic { target: Target, message: Diagnostic },
    #[serde(rename = "build-finished")]
    Finished { success: bool },
    #[serde(other)]
    Other,
}

#[derive(Default)]
pub(super) struct Build {
    pub(super) artifacts: Vec<Artifact>,
    pub(super) gaps: Vec<String>,
    pub(super) finished: Option<bool>,
}

fn verified_compiler(
    root: &Path,
    tc: &Toolchain,
    run: &RunDir,
    wrapper: &Path,
) -> Result<PathBuf, Error> {
    // Stable Cargo resolves build.rustc, including inherited configuration and relative paths.
    // A dry run on an empty private target directory asks the wrapper for -vV without building.
    let probe = run.0.join("selected-compiler");
    let scratch = run.0.join("compiler-probe");
    let output = cargo()
        .current_dir(root)
        .args(["clean", "--dry-run", "--locked", "--target-dir"])
        .arg(&scratch)
        .env("CARGO_BUILD_BUILD_DIR", &scratch)
        .env("CARGO_CACHE_RUSTC_INFO", "0")
        .env("RUSTC_WORKSPACE_WRAPPER", wrapper)
        .env("CRATELENS_WRAPPING", "1")
        .env(
            "CRATELENS_COMPILER_ID",
            format!("{} {}", tc.commit, tc.host),
        )
        .env("CRATELENS_SYSROOT", &tc.sysroot)
        .env("CRATELENS_COMPILER_PROBE", &probe)
        .output()
        .map_err(|e| Error::Incomplete(format!("toolchain_mismatch: probe Cargo compiler: {e}")))?;
    if !output.status.success() {
        return Err(Error::Incomplete(format!(
            "toolchain_mismatch: probe Cargo compiler: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    std::fs::read_to_string(probe)
        .map(PathBuf::from)
        .map_err(|e| {
            Error::Incomplete(format!(
                "toolchain_mismatch: Cargo did not identify its compiler: {e}"
            ))
        })
}

fn check_command(
    root: &Path,
    s: &Selection,
    tc: &Toolchain,
    output: &Path,
    facts: &Path,
    wrapper: &Path,
    compiler: &Path,
) -> Command {
    let mut command = workspace_check(s, &tc.host);
    command
        .current_dir(root)
        .args(["--message-format=json", "--color=never"])
        .arg("--target-dir")
        .arg(output)
        .env("CARGO_TARGET_DIR", output)
        .env("CARGO_BUILD_BUILD_DIR", output)
        .env("RUSTC_WORKSPACE_WRAPPER", wrapper)
        // Pin the exact frontend that passed the probes for this scan, including bare PATH selections.
        .env("RUSTC", compiler)
        .env("CRATELENS_VERIFIED_COMPILER", compiler)
        .env_remove("CRATELENS_COMPILER_PROBE")
        .env("CRATELENS_WRAPPING", "1")
        .env("CRATELENS_SYSROOT", &tc.sysroot)
        .env("CRATELENS_WORKSPACE_ROOT", root)
        .env(
            "CRATELENS_MEMBER_SOURCES",
            facts.with_file_name("members.json"),
        )
        .env("CRATELENS_FACTS_DIR", facts)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

struct CargoResult {
    build: Build,
    status: ExitStatus,
    diagnostics: String,
}

impl CargoResult {
    fn missing_lock(&self) -> bool {
        !self.status.success()
            && self.build.finished.is_none()
            && self.build.artifacts.is_empty()
            && missing_lock_message(&self.diagnostics)
    }
}

fn collect(root: &Path, mut command: Command) -> Result<CargoResult, Error> {
    let mut child = command
        .spawn()
        .map_err(|e| Error::Incomplete(format!("compile_failed: cargo check: {e}")))?;
    let stderr = child.stderr.take().expect("piped Cargo stderr");
    // Drain diagnostics while reading structured messages to avoid blocking either pipe.
    let messages = thread::spawn(move || {
        BufReader::new(stderr)
            .lines()
            .collect::<io::Result<Vec<_>>>()
    });
    let mut build = Build::default();
    for line in BufReader::new(child.stdout.take().expect("piped Cargo stdout")).lines() {
        match line.and_then(|s| serde_json::from_str::<Message>(&s).map_err(io::Error::other)) {
            Ok(Message::Artifact(artifact)) => build.artifacts.push(artifact),
            Ok(Message::Finished { success }) => build.finished = Some(success),
            Ok(Message::Diagnostic { target, message }) if message.level == "error" => {
                build.gaps.push(message.summary(root, &target.name));
            }
            Ok(_) => {}
            Err(e) => build.gaps.push(format!(
                "driver_io_error: could not read Cargo message: {e}"
            )),
        }
    }
    let result = child
        .wait()
        .map_err(|e| Error::Incomplete(format!("compile_failed: wait for Cargo: {e}")))?;
    let diagnostics = messages
        .join()
        .map_err(|_| Error::Incomplete("driver_io_error: reading Cargo diagnostics failed".into()))?
        .map_err(|e| Error::Incomplete(format!("driver_io_error: Cargo stderr: {e}")))?
        .join("\n");
    Ok(CargoResult {
        build,
        status: result,
        diagnostics,
    })
}

pub(super) fn build(
    root: &Path,
    s: &Selection,
    tc: &Toolchain,
    run: &RunDir,
    build_dir: &Path,
) -> Result<Build, Error> {
    let wrapper = env::current_exe()
        .map_err(|e| Error::Incomplete(format!("driver_io_error: locate launcher: {e}")))?;
    let compiler = verified_compiler(root, tc, run, &wrapper)?;
    let command = || {
        check_command(
            root,
            s,
            tc,
            build_dir,
            &run.0.join("facts"),
            &wrapper,
            &compiler,
        )
    };
    // Let Cargo resolve its configured lock (including inherited or included config) read-only.
    let mut locked = command();
    locked.arg("--locked");
    let mut outcome = collect(root, locked)?;
    let private_lock = outcome.missing_lock();
    if private_lock {
        // Cargo distinguishes absent locks from existing locks that need updating. Only
        // the absent case may resolve a new graph, using an entirely private lockfile.
        let mut isolated = command();
        isolated.env("CARGO_RESOLVER_LOCKFILE_PATH", run.0.join("Cargo.lock"));
        outcome = collect(root, isolated)?;
    }
    let CargoResult {
        mut build,
        status: result,
        diagnostics,
    } = outcome;
    if !result.success() {
        if build.finished.is_none() && selection_error(&diagnostics) {
            return Err(Error::Config(diagnostics));
        }
        for line in diagnostics.lines() {
            if let Some(reason) = line
                .trim_start()
                .strip_prefix("cratelens toolchain_mismatch:")
            {
                build.gaps.push(format!("toolchain_mismatch:{}", reason));
            }
        }
        if !build
            .gaps
            .iter()
            .any(|s| s.starts_with("compile_failed:") || s.starts_with("toolchain_mismatch:"))
        {
            let reason = cargo_failure(&diagnostics);
            build
                .gaps
                .push(format!("compile_failed: {reason} ({result})"));
        }
        // A lib and its test harness can emit identical compiler diagnostics.
        build.gaps.sort();
        build.gaps.dedup();
        if let Some(first) = build
            .gaps
            .iter_mut()
            .find(|g| g.starts_with("compile_failed:"))
        {
            first.push('\n');
            first.push_str(&super::invocation::reproduce(
                s,
                &tc.release,
                &tc.host,
                private_lock,
            ));
        }
    } else if build.finished != Some(true) {
        build
            .gaps
            .push("driver_io_error: missing or inconsistent Cargo completion record".into());
    }
    Ok(build)
}

// Outside workspaces Cargo keeps responsibility for dependency freshness. Only
// member products are removed; all facts in this invocation must come from its own driver.
pub(super) fn clear_workspace_products(
    root: &Path,
    packages: &BTreeMap<String, Package>,
    selection: &Selection,
    tc: &Toolchain,
    build_dir: &Path,
    run: &RunDir,
) -> bool {
    if !build_dir.exists() {
        return true;
    }
    let command = || {
        let mut cmd = cargo();
        cmd.current_dir(root)
            .arg("clean")
            .arg("--profile")
            .arg(&selection.profile)
            .arg("--target-dir")
            .arg(build_dir)
            .arg("--target")
            .arg(selection.target.as_deref().unwrap_or(&tc.host))
            .env("CARGO_BUILD_BUILD_DIR", build_dir);
        for p in packages.values() {
            cmd.arg("-p").arg(&p.name);
        }
        cmd
    };
    let Ok(o) = command().arg("--locked").output() else {
        return false;
    };
    if o.status.success() {
        return true;
    }
    missing_lock_message(&String::from_utf8_lossy(&o.stderr))
        && command()
            .env("CARGO_RESOLVER_LOCKFILE_PATH", run.0.join("Cargo.lock"))
            .output()
            .is_ok_and(|res| res.status.success())
}
