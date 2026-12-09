mod inventory;
mod limits;
mod manifest;
mod patches;

pub(crate) use inventory::workspace_inventory;
pub(crate) use limits::LimitsPolicy;
pub(crate) use manifest::ManifestPolicy;

use crate::check::Selection;
use crate::report::{Finding, Location, Severity};
use std::path::Path;

#[derive(Default)]
pub(crate) struct Observations {
    pub findings: Vec<Finding>,
    pub gaps: Vec<String>,
}

impl Observations {
    fn missing(&mut self, message: impl std::fmt::Display) {
        self.gaps.push(format!("driver_io_error: {message}"));
    }

    fn record(
        &mut self,
        rule: &str,
        owner: &str,
        target: &str,
        file: &str,
        message: String,
        severity: Severity,
    ) {
        self.findings.push(Finding {
            rule: rule.into(),
            source: owner.into(),
            target: target.into(),
            kind: rule.into(),
            origin: file.into(),
            reason: message,
            severity,
            location: Some(Location {
                file: file.into(),
                line: 1,
                column: 1,
                message: String::new(),
            }),
            ..Default::default()
        });
    }
}

pub(crate) fn inspect(
    root: &Path,
    selection: &Selection,
    host: &str,
    manifest: Option<&ManifestPolicy>,
    limits: Option<&LimitsPolicy>,
) -> Observations {
    let mut out = Observations::default();
    if let Some(policy) = manifest {
        manifest::check(root, selection, host, policy, &mut out);
    }
    if let Some(policy) = limits {
        limits::check(root, policy, &mut out);
    }
    out
}
