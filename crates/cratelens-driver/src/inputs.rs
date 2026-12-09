use rustc_span::source_map::{FileLoader, RealFileLoader};
use rustc_span::{SourceFileHash, SourceFileHashAlgorithm};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub(super) struct Inputs(Arc<Mutex<BTreeMap<PathBuf, String>>>);

impl Inputs {
    pub fn install(&self, config: &mut rustc_interface::interface::Config) {
        config.file_loader = Some(Box::new(Loader {
            inner: config
                .file_loader
                .take()
                .unwrap_or_else(|| Box::new(RealFileLoader)),
            reads: self.clone(),
        }));
    }

    pub fn take(&self) -> BTreeMap<PathBuf, String> {
        std::mem::take(&mut *self.0.lock().expect("compiler input map"))
    }

    fn record(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let hash =
            SourceFileHash::new_in_memory(SourceFileHashAlgorithm::Sha256, bytes).to_string();
        let digest = hash
            .strip_prefix("sha256=")
            .ok_or_else(|| io::Error::other("unexpected compiler hash"))?;
        // Retain the requested name as well as its bytes. A later symlink change must invalidate the read.
        let path = std::path::absolute(path)?;
        let old = self
            .0
            .lock()
            .expect("compiler input map")
            .insert(path, digest.into());
        if old.as_deref().is_some_and(|v| v != digest) {
            return Err(io::Error::other("compiler input changed during analysis"));
        }
        Ok(())
    }
}

struct Loader {
    inner: Box<dyn FileLoader + Send + Sync>,
    reads: Inputs,
}
impl FileLoader for Loader {
    fn file_exists(&self, p: &Path) -> bool {
        self.inner.file_exists(p)
    }
    fn current_directory(&self) -> io::Result<PathBuf> {
        self.inner.current_directory()
    }
    fn read_file(&self, p: &Path) -> io::Result<String> {
        let text = self.inner.read_file(p)?;
        self.reads.record(p, text.as_bytes())?;
        Ok(text)
    }
    fn read_binary_file(&self, p: &Path) -> io::Result<Arc<[u8]>> {
        let bytes = self.inner.read_binary_file(p)?;
        self.reads.record(p, &bytes)?;
        Ok(bytes)
    }
}
