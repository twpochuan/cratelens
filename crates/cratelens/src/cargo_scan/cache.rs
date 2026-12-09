// Cargo keeps dependency artifacts across checks. Each check clears workspace products
// before compilation and writes its observed facts to a separate temporary directory.
use crate::launcher::Toolchain;
use crate::selection::Selection;
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

const RETAINED_BYTES: u64 = 1024 * 1024 * 1024;
const OWNER: &str = "CrateLens dependency cache 1\n";

pub(super) struct Cache {
    pub(super) build: PathBuf,
    directory: PathBuf,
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

fn use_key(root: &Path, selection: &Selection, tc: &Toolchain) -> String {
    let mut hash = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    field(root.as_os_str().as_encoded_bytes());
    field(tc.sysroot.as_os_str().as_encoded_bytes());
    field(tc.commit.as_bytes());
    field(tc.host.as_bytes());
    field(selection.target.as_deref().unwrap_or(&tc.host).as_bytes());
    field(selection.profile.as_bytes());
    // Cargo fingerprints the actual dependency graph, including features and lockfile inputs.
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

// Preserve the active slot first, then the most recently modified other slots that fit.
// Only directories with the private slot naming convention are eligible for eviction.
fn retain_slots(directory: &Path, active: &Path, mut remaining: u64) -> io::Result<()> {
    let mut slots = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(digest) = name.to_str().and_then(|name| name.strip_prefix("slot-")) else {
            continue;
        };
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if !entry.file_type()?.is_dir() {
            return Err(io::Error::other("invalid Cargo cache slot"));
        }
        let path = entry.path();
        slots.push((
            path != active,
            std::cmp::Reverse(entry.metadata()?.modified()?),
            path,
        ));
    }
    slots.sort();
    for (_, _, path) in slots {
        let mut available = remaining;
        if size_over(&path, &mut available)? {
            evict(&path)?;
        } else {
            remaining = available;
        }
    }
    Ok(())
}

impl Cache {
    pub(super) fn open(root: &Path, selection: &Selection, tc: &Toolchain) -> Option<Self> {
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
        let build = dir.join(format!("slot-{}", use_key(root, selection, tc)));
        // Retire the previous single-slot layout under the same ownership and lock.
        evict(&dir.join("build")).ok()?;
        retain_slots(&dir, &build, RETAINED_BYTES).ok()?;
        // Cargo creates the target directory and its CACHEDIR.TAG together.
        Some(Self {
            build,
            directory: dir,
            _lock: lock,
        })
    }
}
impl Drop for Cache {
    fn drop(&mut self) {
        let _ = retain_slots(&self.directory, &self.build, RETAINED_BYTES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retains_a_global_budget_across_slots_and_leaves_unrelated_files_alone() {
        let run = crate::cargo_scan::invocation::RunDir::create().unwrap();
        let slots: Vec<_> = (1..=3)
            .map(|n| run.0.join(format!("slot-{n:064x}")))
            .collect();
        for p in &slots {
            fs::create_dir(p).unwrap();
            fs::write(p.join("dep"), [0; 7]).unwrap();
        }
        fs::write(run.0.join("user-file"), "keep").unwrap();
        retain_slots(&run.0, &slots[0], 14).unwrap();
        assert!(slots[0].is_dir());
        assert_eq!(slots.iter().filter(|p| p.is_dir()).count(), 2);
        retain_slots(&run.0, &slots[0], 6).unwrap();
        assert!(!slots.iter().any(|p| p.exists()));
        assert_eq!(fs::read(run.0.join("user-file")).unwrap(), b"keep");
    }

    #[test]
    fn counts_nested_retained_bytes_and_detects_overflow_even_on_sparse_files() {
        let run = crate::cargo_scan::invocation::RunDir::create().unwrap();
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
