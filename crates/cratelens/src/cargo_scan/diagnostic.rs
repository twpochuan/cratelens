//! Keep useful context without copying rendered source lines into reports.
use crate::workspace_paths;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

#[derive(Deserialize)]
pub(super) struct Diagnostic {
    pub level: String,
    message: String,
    code: Option<Code>,
    #[serde(default)]
    spans: Vec<Span>,
    #[serde(default)]
    children: Vec<Child>,
}

#[derive(Deserialize)]
struct Code {
    code: String,
}

#[derive(Deserialize)]
struct Span {
    is_primary: bool,
    file_name: String,
    line_start: usize,
    column_start: usize,
}

#[derive(Deserialize)]
struct Child {
    level: String,
    message: String,
}

impl Diagnostic {
    pub fn summary(&self, root: &Path, target: &str) -> String {
        let mut out = format!("compile_failed: {target}: ");
        // For a lifetime mismatch rustc points at both ends of the signature.
        for site in self.spans.iter().filter(|s| s.is_primary).take(2) {
            if let Some(file) = workspace_paths::relative(root, &root.join(&site.file_name))
                && !file.chars().any(char::is_control)
            {
                write!(out, "{file}:{}:{} ", site.line_start, site.column_start).unwrap();
            }
        }
        if let Some(c) = &self.code {
            write!(out, "[{}] ", c.code).unwrap();
        }
        // Project messages such as compile_error! must not create extra command lines.
        out.push_str(&self.message.replace(char::is_control, " "));
        // rustc reports the lint level and its suggested action as children.
        // Skip multiline excerpts, paths and long notes such as trait candidate lists.
        for level in ["note", "help"] {
            if let Some(child) = self.children.iter().rev().find(|c| {
                c.level == level
                    && c.message.len() <= 180
                    && !c.message.contains(['/', '\\'])
                    && !c.message.chars().any(char::is_control)
            }) {
                write!(out, "\n  {level}: {}", child.message).unwrap();
            }
        }
        out
    }
}

// Cargo checks minimum Rust versions before rustc emits JSON diagnostics.
// The same package may be listed for its library and test compilations.
pub(super) fn cargo_failure(stderr: &str) -> String {
    let mut lines = stderr.lines();
    let Some(reason) = lines.find(|s| s.starts_with("error: ")) else {
        return "Cargo did not complete".into();
    };
    let mut out = reason.to_owned();
    if reason.starts_with("error: rustc ")
        && reason.ends_with(" is not supported by the following packages:")
    {
        let packages: BTreeSet<_> = lines
            .map(str::trim)
            .take_while(|line| line.contains(" requires rustc "))
            .collect();
        for package in packages.iter().take(5) {
            write!(out, " {package}.").unwrap();
        }
        if packages.len() > 5 {
            write!(out, " And {} more.", packages.len() - 5).unwrap();
        }
        out.push_str(" Use a CrateLens release with a compatible analysis compiler.");
    }
    out
}
