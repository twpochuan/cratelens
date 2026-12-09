// Only third-party Cargo build products persist. Every invocation owns its fact
// directory and recompiles all workspace packages under the selected configuration.
use crate::check::Selection;
use crate::launcher::Toolchain;
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const RETAINED_BYTES: u64 = 1024 * 1024 * 1024;
const OWNER: &str = "CrateLens dependency cache 1\n";

pub(super) struct Cache {
    pub(super) build: PathBuf,
    // Held through compilation, input verification, and eviction.
    _lock: fs::File,
}

fn cache_base() -> Option<PathBuf> {
    if let Some(p) = env::var_os("CRATELENS_CACHE_DIR") {
        return Some(PathBuf::from(p));
    }
    if cfg!(windows) {
        return env::var_os("LOCALAPPDATA").map(PathBuf::from);
    }
    if let Some(p) = env::var_os("XDG_CACHE_HOME") {
        return Some(p.into());
    }
    env::var_os("HOME").map(|home| {
        PathBuf::from(home).join(if cfg!(target_os = "macos") {
            "Library/Caches"
        } else {
            ".cache"
        })
    })
}

fn owned_directory(base: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(base)?;
    let dir = base.join("cratelens-cargo-v1");
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&dir) {
        Ok(()) => fs::write(dir.join("owner"), OWNER)?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    if !dir.symlink_metadata()?.is_dir() || fs::read(dir.join("owner"))? != OWNER.as_bytes() {
        return Err(io::Error::other(
            "cache directory is not owned by CrateLens",
        ));
    }
    Ok(dir)
}

fn git_head(root: &Path) -> Option<Vec<u8>> {
    let result = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    (result.status.success() && !result.stdout.is_empty()).then_some(result.stdout)
}

fn use_key(root: &Path, head: &[u8], selection: &Selection, tc: &Toolchain) -> String {
    let mut hash = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    field(root.as_os_str().as_encoded_bytes());
    field(head);
    field(tc.sysroot.as_os_str().as_encoded_bytes());
    field(tc.commit.as_bytes());
    field(tc.host.as_bytes());
    field(selection.target.as_deref().unwrap_or(&tc.host).as_bytes());
    field(selection.profile.as_bytes());
    for f in &selection.features {
        field(f.as_bytes());
    }
    field(&[
        selection.all_features as u8,
        selection.no_default_features as u8,
    ]);
    let flags: std::collections::BTreeMap<_, _> = env::vars_os()
        .filter(|(k, _)| {
            let name = k.to_string_lossy();
            name == "RUSTFLAGS" || (name.starts_with("CARGO_") && name.contains("RUSTFLAGS"))
        })
        .collect();
    for (k, v) in flags {
        field(k.as_encoded_bytes());
        field(v.as_encoded_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn size_over(path: &Path, remaining: &mut u64) -> io::Result<bool> {
    for entry in fs::read_dir(path)? {
        let e = entry?;
        if e.file_type()?.is_dir() {
            if size_over(&e.path(), remaining)? {
                return Ok(true);
            }
        } else {
            let size = e.path().symlink_metadata()?.len();
            let Some(next) = remaining.checked_sub(size) else {
                return Ok(true);
            };
            *remaining = next;
        }
    }
    Ok(false)
}

fn evict(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => Err(io::Error::other("unexpected file at Cargo cache directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn over_limit(path: &Path) -> bool {
    let mut remaining = RETAINED_BYTES;
    size_over(path, &mut remaining).unwrap_or(true)
}

impl Cache {
    pub(super) fn open(root: &Path, selection: &Selection, tc: &Toolchain) -> Option<Self> {
        // A source snapshot without a Git candidate uses a disposable target.
        let head = git_head(root)?;
        let base = cache_base()?;
        if !base.is_absolute() {
            return None;
        }
        let dir = owned_directory(&base).ok()?;
        for name in ["owner", "lock", "identity"] {
            if fs::symlink_metadata(dir.join(name)).is_ok_and(|m| !m.is_file()) {
                return None;
            }
        }
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))
            .ok()?;
        // A concurrent invocation uses an independent temporary build.
        lock.try_lock().ok()?;
        let key = use_key(root, &head, selection, tc);
        let build = dir.join("build");
        if fs::symlink_metadata(&build).is_ok_and(|m| !m.is_dir()) {
            return None;
        }
        if fs::read_to_string(dir.join("identity")).as_deref().ok() != Some(key.as_str())
            || over_limit(&build)
        {
            evict(&build).ok()?;
            fs::write(dir.join("identity"), key).ok()?;
        }
        // Cargo creates the target directory and its CACHEDIR.TAG together.
        Some(Self { build, _lock: lock })
    }
}
impl Drop for Cache {
    fn drop(&mut self) {
        if over_limit(&self.build) {
            let _ = evict(&self.build);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_nested_retained_bytes_and_detects_overflow_even_on_sparse_files() {
        let run = super::super::RunDir::create().unwrap();
        fs::create_dir(run.0.join("nested")).unwrap();
        fs::write(run.0.join("unit"), [0; 7]).unwrap();
        fs::File::create(run.0.join("nested/artifact"))
            .unwrap()
            .set_len(10)
            .unwrap();
        assert!(!size_over(&run.0, &mut 17).unwrap());
        assert!(size_over(&run.0, &mut 16).unwrap());
    }
}
