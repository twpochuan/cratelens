use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) struct WorkspacePaths {
    root: PathBuf,
    relative: HashMap<PathBuf, Option<String>>,
}

impl WorkspacePaths {
    pub(crate) fn new(root: &Path) -> io::Result<Self> {
        Ok(Self {
            root: root.canonicalize()?,
            relative: HashMap::new(),
        })
    }

    pub(crate) fn relative(&mut self, source: &Path) -> Option<String> {
        if let Some(cached) = self.relative.get(source) {
            return cached.clone();
        }
        let result = source.canonicalize().ok().and_then(|absolute| {
            let relative = absolute.strip_prefix(&self.root).ok()?;
            relative.to_str().map(str::to_owned)
        });
        self.relative.insert(source.to_owned(), result.clone());
        result
    }
}
