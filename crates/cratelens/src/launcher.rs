use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};

#[cfg(target_os = "windows")]
const LOADER_PATH: (&str, &str) = ("PATH", "bin");
#[cfg(target_os = "macos")]
const LOADER_PATH: (&str, &str) = ("DYLD_LIBRARY_PATH", "lib");
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const LOADER_PATH: (&str, &str) = ("LD_LIBRARY_PATH", "lib");

fn output_text(command: &mut Command, operation: &str) -> Result<String, String> {
    checked_output(command.output(), operation)
}

fn checked_output(output: io::Result<Output>, operation: &str) -> Result<String, String> {
    let output = output.map_err(|e| format!("{operation}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{operation} ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    let text = String::from_utf8(output.stdout).map_err(|e| format!("{operation}: {e}"))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

fn version_field<'a>(output: &'a str, label: &str) -> Result<&'a str, String> {
    output
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("rustc -vV did not report {label}"))
}

pub(crate) struct Toolchain {
    pub(crate) release: String,
    pub(crate) commit: String,
    pub(crate) host: String,
    pub(crate) sysroot: PathBuf,
}

impl Toolchain {
    pub(crate) fn discover() -> Result<Self, String> {
        let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let version = output_text(Command::new(&rustc).arg("-vV"), "inspect rustc version")?;
        let root = output_text(
            Command::new(&rustc).args(["--print", "sysroot"]),
            "locate rustc sysroot",
        )?;
        let sysroot = PathBuf::from(root);
        if !sysroot.is_absolute() || !sysroot.is_dir() {
            return Err(format!("invalid rustc sysroot: {}", sysroot.display()));
        }
        let host = version_field(&version, "host: ")?;
        Ok(Self {
            release: version_field(&version, "release: ")?.to_owned(),
            commit: version_field(&version, "commit-hash: ")?.to_owned(),
            host: host.to_owned(),
            sysroot,
        })
    }

    pub(crate) fn target_cfg(&self, target: &str) -> Result<BTreeSet<String>, String> {
        let output = output_text(
            Command::new(native_compiler(&self.sysroot))
                .args(["--print", "cfg", "--target", target]),
            "read selected target configuration",
        )?;
        Ok(output.lines().map(str::to_owned).collect())
    }

    pub(crate) fn driver(&self) -> Result<Command, String> {
        driver_command(&self.sysroot)
    }

    pub(crate) fn check_driver(&self) -> Result<(), String> {
        // An incompatible compiler can abort the driver before it prints its identity.
        let pin: toml::Table = toml::from_str(include_str!("../../../rust-toolchain.toml"))
            .map_err(|e| format!("invalid embedded rust-toolchain.toml: {e}"))?;
        let required = pin
            .get("toolchain")
            .and_then(|t| t.get("channel"))
            .and_then(toml::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("missing channel in embedded rust-toolchain.toml")?;
        if self.release != required {
            return Err(format!(
                "selected rustc {} ({}). CrateLens requires official Rust {required}. \
                 Clear conflicting RUSTC and CARGO overrides and run 'rustup run {required} cratelens doctor'.",
                self.release, self.host
            ));
        }
        let identity = output_text(
            self.driver()?.arg("--identity"),
            "load matching cratelens-driver",
        )?;
        let expected = format!(
            "{} {} {} {}",
            self.commit,
            self.host,
            env!("CARGO_PKG_VERSION"),
            include_str!("../../facts-version.txt").trim()
        );
        if identity != expected {
            let recovery = if identity
                .split_whitespace()
                .take(2)
                .eq([&*self.commit, &*self.host])
            {
                "Install both executables from the same archive."
            } else {
                "Select the compiler and host matching the installed driver."
            };
            return Err(format!(
                "driver identity mismatch: expected {expected}, got {identity}. {recovery}"
            ));
        }
        Ok(())
    }
}

fn driver_command(sysroot: &Path) -> Result<Command, String> {
    let driver_name = format!("cratelens-driver{}", env::consts::EXE_SUFFIX);
    let driver = env::current_exe()
        .map_err(|e| format!("locate launcher executable: {e}"))?
        .with_file_name(driver_name);
    let (key, subdir) = LOADER_PATH;
    let mut paths = vec![sysroot.join(subdir)];
    if let Some(original) = env::var_os(key) {
        paths.extend(env::split_paths(&original));
    }
    let path = env::join_paths(paths).map_err(|e| format!("prepare {key}: {e}"))?;
    let mut command = Command::new(driver);
    command.env(key, path).env_remove("RUSTC_BOOTSTRAP");
    Ok(command)
}

fn native_compiler(sysroot: &Path) -> PathBuf {
    sysroot
        .join("bin")
        .join(format!("rustc{}", env::consts::EXE_SUFFIX))
}

// Opening a regular file does not establish that the OS can execute it. Keep
// searching on the same lookup failures as PATH execution. A started compiler
// owns its result, including a nonzero exit status.
fn compiler_version(name: &Path) -> Result<(PathBuf, String), String> {
    let search = name.file_name() == Some(name.as_os_str());
    let candidates = if search {
        let path = env::var_os("PATH").ok_or("no PATH for the Cargo compiler")?;
        env::split_paths(&path).map(|dir| dir.join(name)).collect()
    } else {
        vec![name.to_owned()]
    };
    for candidate in candidates {
        #[cfg(windows)]
        let candidate = if candidate.extension().is_none() {
            candidate.with_extension("exe")
        } else {
            candidate
        };
        if search && !candidate.is_file() {
            continue;
        }
        let path = std::path::absolute(candidate).map_err(|e| format!("locate compiler: {e}"))?;
        let result = Command::new(&path).arg("-vV").output();
        if search
            && let Err(e) = &result
            && matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
            )
        {
            continue;
        }
        let version = checked_output(result, &format!("probe {} -vV", path.display()))?;
        return Ok((path, version));
    }
    Err(format!(
        "cannot find an executable Cargo compiler named {}",
        name.display()
    ))
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct CompilerProbe {
    pub(crate) path: PathBuf,
    pub(crate) bootstrap_digest: Vec<u8>,
}

// Run the probes inside Cargo's wrapper environment. Keep argv[0]: multicall
// frontends can select the tool according to the name used to invoke them.
fn probe_compiler(compiler: &Path, marker: &Path) -> Result<(), String> {
    let (actual, version) = compiler_version(compiler)?;
    let query = |path: &Path, args: &[&str]| {
        output_text(
            Command::new(path).args(args),
            &format!("probe {} {}", path.display(), args.join(" ")),
        )
    };
    let commit = version_field(&version, "commit-hash: ")?;
    let host = version_field(&version, "host: ")?;
    let expected = env::var("CRATELENS_COMPILER_ID").map_err(|e| e.to_string())?;
    if format!("{commit} {host}") != expected {
        return Err(format!(
            "Cargo compiler reports {commit} {host}, expected {expected}"
        ));
    }
    let sysroot = env::var_os("CRATELENS_SYSROOT")
        .map(PathBuf::from)
        .ok_or("missing analysis sysroot")?;
    let root = query(&actual, &["--print", "sysroot"])?;
    let canonical = |path: &Path| {
        crate::workspace_paths::canonical(path)
            .map_err(|e| format!("resolve compiler sysroot {}: {e}", path.display()))
    };
    if !Path::new(&root).is_absolute() || canonical(Path::new(&root))? != canonical(&sysroot)? {
        return Err(format!(
            "Cargo compiler reports sysroot {root}, expected {}",
            sysroot.display()
        ));
    }
    let cfg = |path: &Path| -> Result<BTreeSet<String>, String> {
        Ok(query(path, &["--print", "cfg"])?
            .lines()
            .map(str::to_owned)
            .collect())
    };
    if cfg(&actual)? != cfg(&native_compiler(&sysroot))? {
        return Err(format!(
            "{} reports a different cfg set from the native compiler",
            actual.display()
        ));
    }
    // Cargo has applied [env], including forced overrides. Distinguish an
    // absent value from a present empty one without recording the raw setting.
    let probe = CompilerProbe {
        path: actual,
        bootstrap_digest: env::var_os("RUSTC_BOOTSTRAP")
            .map(|value| Sha256::digest(value.as_encoded_bytes()).to_vec())
            .unwrap_or_default(),
    };
    serde_json::to_vec(&probe)
        .map_err(io::Error::other)
        .and_then(|data| fs::write(marker, data))
        .map_err(|e| format!("record selected compiler: {e}"))?;
    println!("{version}");
    Ok(())
}

pub(crate) fn wrap(args: &[OsString]) -> ExitCode {
    let Some((compiler, flags)) = args.split_first() else {
        eprintln!("missing Cargo compiler argument");
        return ExitCode::from(2);
    };
    if let Some(file) = env::var_os("CRATELENS_COMPILER_PROBE")
        && matches!(flags, [flag] if flag == "-vV")
    {
        return match probe_compiler(Path::new(compiler), Path::new(&file)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }
    let compiler_query = flags.iter().any(|flag| {
        let flag = flag.to_string_lossy();
        matches!(
            flag.as_ref(),
            "-vV" | "-V" | "--version" | "--print" | "--help"
        ) || flag.starts_with("--print=")
    });
    let mut command = if compiler_query {
        Command::new(compiler)
    } else {
        let Some(sysroot) = env::var_os("CRATELENS_SYSROOT") else {
            eprintln!("missing analysis sysroot");
            return ExitCode::from(2);
        };
        if env::var_os("CRATELENS_VERIFIED_COMPILER").as_ref() != Some(compiler) {
            eprintln!(
                "cratelens toolchain_mismatch: Cargo selected an unverified compiler: {}",
                Path::new(compiler).display()
            );
            return ExitCode::from(2);
        }
        let mut command = match driver_command(Path::new(&sysroot)) {
            Ok(command) => command,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(2);
            }
        };
        // Honor a named private-compiler crate for this invocation only. A blanket bootstrap
        // in the caller must never grant unstable features to the inspected workspace.
        if let Some(name) = flags
            .windows(2)
            .find(|pair| pair[0] == "--crate-name")
            .map(|pair| &pair[1])
            && let Some(allow) = env::var_os("RUSTC_BOOTSTRAP")
            && allow
                .to_str()
                .is_some_and(|value| value.split(',').any(|entry| Some(entry) == name.to_str()))
        {
            command.env("RUSTC_BOOTSTRAP", name);
        }
        command.arg("--workspace-rustc").arg(compiler);
        command
    };
    match command.args(flags).status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(2),
        ),
        Err(error) => {
            eprintln!("could not start Cargo compiler: {error}");
            ExitCode::from(2)
        }
    }
}

struct ProbeDirectory(PathBuf);

impl ProbeDirectory {
    fn create() -> io::Result<Self> {
        let builder = &mut DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        let base = env::temp_dir();
        for attempt in 0..256 {
            let path = base.join(format!("cratelens-probe-{}-{attempt}", std::process::id()));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "probe directories occupied",
        ))
    }
}

impl Drop for ProbeDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn doctor(source: Option<&Path>) -> Result<(), String> {
    let toolchain = Toolchain::discover()?;
    toolchain.check_driver()?;
    if let Some(source) = source {
        let out =
            ProbeDirectory::create().map_err(|e| format!("create probe output directory: {e}"))?;
        let status = toolchain
            .driver()?
            .arg("--probe")
            .arg(source)
            .arg("--sysroot")
            .arg(&toolchain.sysroot)
            .arg("--out-dir")
            .arg(&out.0)
            .status()
            .map_err(|e| format!("run HIR probe: {e}"))?;
        if !status.success() {
            return Err(format!("compiler probe failed ({status})"));
        }
    } else {
        println!(
            "rustc: {}\ncommit: {}\nhost: {}\ntarget: {}\nsysroot: {}\nrustc-dev: driver runtime loaded\ndriver: compatible",
            toolchain.release,
            toolchain.commit,
            toolchain.host,
            toolchain.host,
            toolchain.sysroot.display()
        );
    }
    Ok(())
}
