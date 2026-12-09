mod cache;
mod facts;
mod metadata;
pub(crate) use metadata::selected_metadata;

use crate::check::Selection;
use crate::judge::Reference;
use crate::launcher::Toolchain;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;

pub(crate) struct Scan {
    pub inputs: Vec<crate::report::Input>,
    pub refs: Vec<Reference>,
    pub gaps: Vec<String>,
    pub units: Vec<String>,
}

pub(crate) enum Error {
    Config(String),
    Incomplete(String),
}

fn cargo() -> Command {
    let mut command = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    // Empty values suppress both variables inherited from the caller and Cargo config wrappers.
    command
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "");
    command
}

pub(crate) fn workspace_root() -> Result<PathBuf, String> {
    let output = cargo()
        .args(["locate-project", "--workspace", "--message-format=json"])
        .output()
        .map_err(|e| format!("could not launch Cargo: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    #[derive(Deserialize)]
    struct Manifest {
        root: PathBuf,
    }
    let manifest: Manifest = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("invalid Cargo workspace location: {e}"))?;
    manifest
        .root
        .parent()
        .ok_or_else(|| "workspace manifest has no parent".into())
        .map(Path::to_owned)
}

#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
    src_path: PathBuf,
    #[serde(default, rename = "required-features")]
    required_features: Vec<String>,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    manifest_path: PathBuf,
    targets: Vec<Target>,
}

fn packages(root: &Path) -> Result<BTreeMap<String, Package>, Error> {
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

struct RunDir(PathBuf);

impl RunDir {
    fn create() -> io::Result<Self> {
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        for number in 0..1024 {
            let path =
                env::temp_dir().join(format!("cratelens-check-{}-{number}", std::process::id()));
            match builder.create(&path) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
                Ok(()) => return Ok(Self(path)),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free check directory",
        ))
    }
}
impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct Artifact {
    package_id: String,
    target: Target,
    profile: Profile,
    features: Vec<String>,
    filenames: Vec<PathBuf>,
}
#[derive(Deserialize)]
struct Profile {
    test: bool,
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
#[derive(Deserialize)]
struct Diagnostic {
    level: String,
    message: String,
}

#[derive(Default)]
struct Build {
    artifacts: Vec<Artifact>,
    gaps: Vec<String>,
    finished: Option<bool>,
}

fn selection_error(stderr: &str) -> bool {
    stderr
        .lines()
        .filter_map(|s| s.strip_prefix("error: "))
        .any(|s| {
            s.contains("does not contain this feature")
                || s.contains("contain these features")
                || s.contains("does not have the feature")
                || s.starts_with("multiple slashes in feature `")
                || (s.starts_with("feature `")
                    && s.contains("is not allowed to use explicit `dep:` syntax"))
                || s.contains("did not match any packages")
                || s.contains("none of the selected packages contains")
                || (s.starts_with("profile `") && s.contains("is not defined"))
        })
}

fn feature_args(command: &mut Command, selection: &Selection) {
    if selection.all_features {
        command.arg("--all-features");
    }
    if selection.no_default_features {
        command.arg("--no-default-features");
    }
    if !selection.features.is_empty() {
        command.arg("--features").arg(selection.features.join(","));
    }
}

fn missing_lock_message(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.starts_with("error: cannot create the lock file ")
            && line.ends_with(" because --locked was passed to prevent this")
    })
}

pub(crate) fn validate_selection(root: &Path, selection: &Selection) -> Result<(), Error> {
    let custom_profile = !matches!(
        selection.profile.as_str(),
        "dev" | "release" | "test" | "bench"
    );
    if !custom_profile && selection.features.is_empty() {
        return Ok(());
    }
    let scratch = RunDir::create()
        .map_err(|e| Error::Incomplete(format!("driver_io_error: prepare Cargo selection: {e}")))?;
    let target_dir = scratch.0.join("target");
    let probe = || {
        let mut cmd = cargo();
        cmd.current_dir(root)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARGO_BUILD_BUILD_DIR", &target_dir)
            .stdout(Stdio::null());
        cmd
    };
    let run = |cmd: &mut Command| {
        cmd.output().map_err(|e| {
            Error::Incomplete(format!("compile_failed: validate Cargo selection: {e}"))
        })
    };
    let result = |output: std::process::Output| {
        if output.status.success() {
            return Ok(());
        }
        let message = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if selection_error(&message) {
            Err(Error::Config(message))
        } else {
            Err(Error::Incomplete(format!(
                "compile_failed: Cargo selection: {message}"
            )))
        }
    };
    if custom_profile {
        // Cargo resolves inherited and configured profiles. Dry-run these settings against
        // an empty, owned directory, without invoking any build or deleting any file.
        result(run(probe()
            .args(["clean", "--dry-run", "--locked", "--profile"])
            .arg(&selection.profile)
            .arg("--target-dir")
            .arg(&target_dir))?)?;
    }
    if !selection.features.is_empty() {
        let tree = || {
            let mut cmd = probe();
            cmd.args(["tree", "--workspace", "--depth", "0", "--color=never"]);
            if let Some(target) = &selection.target {
                cmd.arg("--target").arg(target);
            }
            feature_args(&mut cmd, selection);
            cmd
        };
        let mut output = run(tree().arg("--locked"))?;
        if !output.status.success()
            && missing_lock_message(&String::from_utf8_lossy(&output.stderr))
        {
            output = run(tree().env("CARGO_RESOLVER_LOCKFILE_PATH", scratch.0.join("Cargo.lock")))?;
        }
        result(output)?;
    }
    Ok(())
}

fn check_command(
    root: &Path,
    s: &Selection,
    tc: &Toolchain,
    output: &Path,
    facts: &Path,
) -> Result<Command, Error> {
    let mut command = cargo();
    command
        .current_dir(root)
        .args([
            "check",
            "--workspace",
            "--all-targets",
            "--keep-going",
            "--message-format=json",
            "--color=never",
            "--profile",
        ])
        .arg(&s.profile)
        .arg("--target")
        .arg(s.target.as_ref().unwrap_or(&tc.host))
        .arg("--target-dir")
        .arg(output)
        .env("CARGO_TARGET_DIR", output)
        .env("CARGO_BUILD_BUILD_DIR", output)
        .env(
            "RUSTC_WORKSPACE_WRAPPER",
            env::current_exe()
                .map_err(|e| Error::Incomplete(format!("driver_io_error: locate launcher: {e}")))?,
        )
        .env("CRATELENS_WRAPPING", "1")
        .env("CRATELENS_SYSROOT", &tc.sysroot)
        .env("CRATELENS_WORKSPACE_ROOT", root)
        .env("CRATELENS_FACTS_DIR", facts)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.env_remove("CRATELENS_RUSTUP_PROXY");
    command.env_remove("CRATELENS_PROXY_DIAGNOSTIC");
    match crate::launcher::rustup_proxy(&tc.sysroot) {
        Ok(proxy) => {
            command.env("CRATELENS_RUSTUP_PROXY", &proxy).env(
                "CRATELENS_PROXY_DIAGNOSTIC",
                format!("verified proxy {}", proxy.display()),
            );
        }
        Err(detail) => {
            command.env("CRATELENS_PROXY_DIAGNOSTIC", detail);
        }
    }
    feature_args(&mut command, s);
    Ok(command)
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

fn collect(mut command: Command) -> Result<CargoResult, Error> {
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
                build.gaps.push(format!(
                    "compile_failed: {}: {}",
                    target.name, message.message
                ));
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

fn build(
    root: &Path,
    s: &Selection,
    tc: &Toolchain,
    run: &RunDir,
    build_dir: &Path,
) -> Result<Build, Error> {
    let command = || check_command(root, s, tc, build_dir, &run.0.join("facts"));
    // Let Cargo resolve its configured lock (including inherited or included config) read-only.
    let mut locked = command()?;
    locked.arg("--locked");
    let mut outcome = collect(locked)?;
    if outcome.missing_lock() {
        // Cargo distinguishes absent locks from existing locks that need updating. Only
        // the absent case may resolve a new graph, using an entirely private lockfile.
        let mut isolated = command()?;
        isolated.env("CARGO_RESOLVER_LOCKFILE_PATH", run.0.join("Cargo.lock"));
        outcome = collect(isolated)?;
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
            let reason = diagnostics
                .lines()
                .find(|s| s.starts_with("error: "))
                .unwrap_or("Cargo did not complete");
            build
                .gaps
                .push(format!("compile_failed: {reason} ({result})"));
        }
    } else if build.finished != Some(true) {
        build
            .gaps
            .push("driver_io_error: missing or inconsistent Cargo completion record".into());
    }
    Ok(build)
}

pub(crate) fn scan(root: &Path, selection: &Selection, tc: &Toolchain) -> Result<Scan, Error> {
    let packages = packages(root)?;
    let run = RunDir::create().map_err(|e| {
        Error::Incomplete(format!(
            "driver_io_error: create isolated analysis directory: {e}"
        ))
    })?;
    let facts_dir = run.0.join("facts");
    fs::create_dir(&facts_dir)
        .map_err(|e| Error::Incomplete(format!("driver_io_error: create facts directory: {e}")))?;
    let cache = cache::Cache::open(root, selection, tc);
    let mut build_dir = run.0.join("build");
    if let Some(c) = &cache
        && clear_workspace_products(root, &packages, selection, tc, &c.build, &run)
    {
        build_dir = c.build.clone();
    }
    let build = build(root, selection, tc, &run, &build_dir)?;
    Ok(facts::reconcile(
        build,
        &packages,
        &facts_dir,
        &build_dir,
        selection.target.as_deref().unwrap_or(&tc.host),
        tc,
        root,
    ))
}

// Outside workspaces Cargo keeps responsibility for dependency freshness. Only
// member products are removed; all facts in this invocation must come from its own driver.
fn clear_workspace_products(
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
