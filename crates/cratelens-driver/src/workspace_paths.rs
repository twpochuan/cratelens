use rustc_span::{FileName, Span, source_map::SourceMap};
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
            root: canonical(root)?,
            relative: HashMap::new(),
        })
    }

    pub(crate) fn location(
        &mut self,
        map: &SourceMap,
        span: Span,
    ) -> Option<(String, usize, usize)> {
        let loc = map.lookup_char_pos(span.lo());
        let file = self.workspace_file(&loc.file.name)?;
        Some((file, loc.line, loc.col.0 + 1))
    }

    pub(crate) fn workspace_file(&mut self, name: &FileName) -> Option<String> {
        let FileName::Real(name) = name else {
            return None;
        };
        self.relative(name.local_path()?)
    }

    fn relative(&mut self, source: &Path) -> Option<String> {
        if let Some(cached) = self.relative.get(source) {
            return cached.clone();
        }
        let result = canonical(source).ok().and_then(|absolute| {
            let relative = absolute.strip_prefix(&self.root).ok()?;
            relative.to_str().map(str::to_owned)
        });
        self.relative.insert(source.to_owned(), result.clone());
        result
    }
}

pub(crate) fn canonical(path: &Path) -> io::Result<PathBuf> {
    path.canonicalize()
}
