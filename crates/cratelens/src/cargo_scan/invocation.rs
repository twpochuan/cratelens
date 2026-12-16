use crate::selection::Selection;
use serde::Deserialize;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub(crate) enum Error {
    Config(String),
    Incomplete(String),
}

pub(super) fn cargo() -> Command {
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

pub(super) struct RunDir(pub(super) PathBuf);

impl RunDir {
    // Cargo before 1.97 can ignore resolver.lockfile-path and write to the
    // checkout. Probe only when --locked has confirmed a missing lock.
    pub(super) fn with_private_lock(&self, mut command: Command) -> Result<Command, String> {
        let mut probe = cargo();
        if let Some(dir) = command.get_current_dir() {
            probe.current_dir(dir);
        }
        let output = probe.arg("--version").output().map_err(|e| {
            format!("toolchain_mismatch: cannot verify Cargo for a private lockfile: {e}")
        })?;
        let text = String::from_utf8_lossy(&output.stdout);
        let version = text
            .strip_prefix("cargo ")
            .and_then(|s| s.split_whitespace().next())
            .unwrap_or("unknown");
        let numbers = version
            .split('.')
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>();
        if !output.status.success()
            || !matches!(numbers.as_deref(), Ok([major, minor, _]) if (*major, *minor) >= (1, 97))
        {
            return Err(format!(
                "toolchain_mismatch: Cargo {version} cannot be verified for a private lockfile. \
                 To avoid creating Cargo.lock in the workspace, use stable Cargo 1.97 or later. \
                 Clear any CARGO override and follow 'cratelens doctor --help'."
            ));
        }
        command.env("CARGO_RESOLVER_LOCKFILE_PATH", self.0.join("Cargo.lock"));
        Ok(command)
    }

    pub(super) fn create() -> io::Result<Self> {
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

pub(super) fn selection_error(stderr: &str) -> bool {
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

pub(super) fn feature_args(command: &mut Command, selection: &Selection) {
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

pub(super) fn workspace_check(s: &Selection, host: &str) -> Command {
    let target = s.target.as_deref().unwrap_or(host);
    let mut check = cargo();
    check.args([
        "check",
        "--workspace",
        "--all-targets",
        "--keep-going",
        "--profile",
        &s.profile,
        "--target",
        target,
    ]);
    feature_args(&mut check, s);
    check
}

// This is a diagnostic command for a human, never an invocation by the scanner.
// Do not turn arbitrary configuration text into shell input.
pub(super) fn reproduce(s: &Selection, release: &str, host: &str, private_lock: bool) -> String {
    let target = s.target.as_deref().unwrap_or(host);
    let context = if private_lock {
        "in a disposable copy (Cargo will create a lockfile)"
    } else {
        "at the workspace root"
    };
    if [release, &s.profile, target]
        .into_iter()
        .chain(s.features.iter().map(String::as_str))
        .any(|arg| {
            arg.is_empty()
                || arg.starts_with('-')
                || !arg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./+".contains(&b))
        })
    {
        let lock = if private_lock { "" } else { " with --locked" };
        return format!(
            "Run cargo check --workspace --all-targets --keep-going manually {context}{lock}. \
             Use the reported compiler, profile, target, requested features and default-feature settings."
        );
    }
    let mut check = workspace_check(s, host);
    if !private_lock {
        check.arg("--locked");
    }
    let args = check
        .get_args()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    format!("For full diagnostics with rustup {context}, run\n  rustup run {release} cargo {args}")
}

pub(super) fn missing_lock_message(stderr: &str) -> bool {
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
            .args(["clean", "--dry-run", "--locked", "--color=never"])
            .arg("--profile")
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
            let mut retry = scratch
                .with_private_lock(tree())
                .map_err(Error::Incomplete)?;
            output = run(&mut retry)?;
        }
        result(output)?;
    }
    Ok(())
}
