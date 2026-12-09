use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[cfg(target_os = "windows")]
const LOADER_PATH: (&str, &str) = ("PATH", "bin");
#[cfg(target_os = "macos")]
const LOADER_PATH: (&str, &str) = ("DYLD_LIBRARY_PATH", "lib");
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const LOADER_PATH: (&str, &str) = ("LD_LIBRARY_PATH", "lib");

fn output_text(command: &mut Command, operation: &str) -> Result<String, String> {
    let output = command.output().map_err(|e| format!("{operation}: {e}"))?;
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

    pub(crate) fn target_cfg(
        &self,
        target: &str,
    ) -> Result<std::collections::BTreeSet<String>, String> {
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
        let identity = output_text(
            self.driver()?.arg("--identity"),
            "load matching cratelens-driver",
        )?;
        let expected = format!("{} {}", self.commit, self.host);
        if identity != expected {
            return Err(format!(
                "driver/compiler identity mismatch: expected {expected}, got {identity}"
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

fn executable(name: &Path) -> Option<PathBuf> {
    if name.file_name().is_none_or(|part| part != name.as_os_str()) {
        return Some(name.to_owned());
    }
    env::split_paths(&env::var_os("PATH")?).find_map(|dir| {
        let candidate = dir.join(name);
        #[cfg(windows)]
        let candidate = if candidate.extension().is_none() {
            candidate.with_extension("exe")
        } else {
            candidate
        };
        candidate.is_file().then_some(candidate)
    })
}

fn native_compiler(sysroot: &Path) -> PathBuf {
    sysroot
        .join("bin")
        .join(format!("rustc{}", env::consts::EXE_SUFFIX))
}

// Image builders can turn rustup's hard links into separate regular files.
fn same_executable(left: &Path, right: &Path) -> io::Result<bool> {
    if same_file::is_same_file(left, right)? {
        return Ok(true);
    }
    let mut left = fs::File::open(left)?;
    let mut right = fs::File::open(right)?;
    let mut remaining = left.metadata()?.len();
    if remaining != right.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = ([0; 16384], [0; 16384]);
    while remaining > 0 {
        let size = remaining.min(a.len() as u64) as usize;
        left.read_exact(&mut a[..size])?;
        right.read_exact(&mut b[..size])?;
        if a[..size] != b[..size] {
            return Ok(false);
        }
        remaining -= size as u64;
    }
    Ok(true)
}

// Homebrew wraps each rustup entry point separately. Match its complete two-line
// launcher and literal paths before treating the inner executable as a proxy.
fn homebrew_launcher(script: &Path, name: &str) -> Option<(String, PathBuf)> {
    let script = crate::workspace_paths::canonical(script).ok()?;
    if script.metadata().ok()?.len() > 4096 {
        return None;
    }
    let target = script
        .parent()?
        .parent()?
        .join("libexec")
        .join("bin")
        .join(name);
    let literal_path = |s: &str| {
        Path::new(s).is_absolute()
            && !s
                .chars()
                .any(|c| c.is_control() || matches!(c, '"' | '$' | '\\' | '`'))
    };
    let contents = fs::read_to_string(script).ok()?;
    let (settings, destination) = contents
        .strip_prefix("#!/bin/bash\nRUSTUP_OVERRIDE_UNIX_FALLBACK_SETTINGS=\"")?
        .strip_suffix("\"  \"$@\"\n")?
        .split_once("\" exec \"")?;
    if !literal_path(settings)
        || !literal_path(destination)
        || Path::new(destination).file_name()? != name
        || !same_file::is_same_file(destination, &target).ok()?
    {
        return None;
    }
    Some((settings.to_owned(), target))
}

// Only admit a rustc proxy if it is rustup itself and selects this same compiler.
pub(crate) fn rustup_proxy(sysroot: &Path) -> Result<PathBuf, String> {
    let rustup = executable(Path::new("rustup")).ok_or("rustup absent from PATH")?;
    let proxy = executable(Path::new("rustc")).ok_or("rustc absent from PATH")?;
    let matched = match homebrew_launcher(&rustup, "rustup") {
        Some((settings, inner)) => {
            homebrew_launcher(&proxy, "rustc").is_some_and(|(other, compiler)| {
                settings == other && same_file::is_same_file(compiler, &inner).unwrap_or(false)
            })
        }
        None => same_executable(&proxy, &rustup).unwrap_or(false),
    };
    if !matched {
        return Err(format!(
            "{} differs from {}",
            proxy.display(),
            rustup.display()
        ));
    }
    let selected = output_text(
        Command::new(&rustup).args(["which", "rustc"]),
        "locate rustup compiler",
    )?;
    if !same_file::is_same_file(&selected, native_compiler(sysroot)).unwrap_or(false) {
        return Err(format!(
            "rustup at {} selected {selected}",
            rustup.display()
        ));
    }
    Ok(proxy)
}

// Other frontends may inject flags. Replaying their original Cargo arguments
// would analyze a different program.
fn cargo_compiler_is_native(compiler: &Path, sysroot: &Path) -> bool {
    let Some(actual) = executable(compiler) else {
        return false;
    };
    same_file::is_same_file(&actual, native_compiler(sysroot)).unwrap_or(false)
        || env::var_os("CRATELENS_RUSTUP_PROXY").is_some_and(|proxy| {
            let expected_name = format!("rustc{}", env::consts::EXE_SUFFIX);
            actual.file_name() == Some(expected_name.as_ref())
                && same_file::is_same_file(&actual, proxy).unwrap_or(false)
        })
}

pub(crate) fn wrap(args: &[OsString]) -> ExitCode {
    let Some((compiler, flags)) = args.split_first() else {
        eprintln!("missing Cargo compiler argument");
        return ExitCode::from(2);
    };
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
        if !cargo_compiler_is_native(Path::new(compiler), Path::new(&sysroot)) {
            let actual = executable(Path::new(compiler)).unwrap_or_else(|| compiler.into());
            let proof = env::var_os("CRATELENS_PROXY_DIAGNOSTIC").unwrap_or_default();
            eprintln!(
                "cratelens toolchain_mismatch: Cargo selected {} ({}), expected {}. {}",
                Path::new(compiler).display(),
                actual.display(),
                native_compiler(Path::new(&sysroot)).display(),
                proof.to_string_lossy()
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
