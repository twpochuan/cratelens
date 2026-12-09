use std::env;
use std::fs::{self, DirBuilder};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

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

struct Toolchain {
    release: String,
    commit: String,
    host: String,
    sysroot: PathBuf,
}

impl Toolchain {
    fn discover() -> Result<Self, String> {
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
        let manifest = sysroot
            .join("lib")
            .join("rustlib")
            .join(format!("manifest-rustc-dev-{host}"));
        if !manifest.is_file() {
            return Err(format!(
                "missing rustc-dev for {host} in {}",
                sysroot.display()
            ));
        }
        Ok(Self {
            release: version_field(&version, "release: ")?.to_owned(),
            commit: version_field(&version, "commit-hash: ")?.to_owned(),
            host: host.to_owned(),
            sysroot,
        })
    }

    fn driver(&self) -> Result<Command, String> {
        let driver_name = format!("cratelens-driver{}", env::consts::EXE_SUFFIX);
        let driver = env::current_exe()
            .map_err(|e| format!("locate launcher executable: {e}"))?
            .with_file_name(driver_name);
        let (key, subdir) = LOADER_PATH;
        let mut paths = vec![self.sysroot.join(subdir)];
        if let Some(original) = env::var_os(key) {
            paths.extend(env::split_paths(&original));
        }
        let path = env::join_paths(paths).map_err(|e| format!("prepare {key}: {e}"))?;
        let mut command = Command::new(driver);
        command.env(key, path).env_remove("RUSTC_BOOTSTRAP");
        Ok(command)
    }

    fn check_driver(&self) -> Result<(), String> {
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
            "rustc: {}\ncommit: {}\nhost: {}\nsysroot: {}\ndriver: compatible",
            toolchain.release,
            toolchain.commit,
            toolchain.host,
            toolchain.sysroot.display()
        );
    }
    Ok(())
}
