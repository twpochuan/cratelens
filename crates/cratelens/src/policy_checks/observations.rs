use crate::report::{Finding, Location, Severity};

#[derive(Default)]
pub(crate) struct Observations {
    pub findings: Vec<Finding>,
    pub gaps: Vec<String>,
    pub unmatched_limits: Vec<String>,
}

impl Observations {
    pub(super) fn missing(&mut self, message: impl std::fmt::Display) {
        self.gaps.push(format!("driver_io_error: {message}"));
    }

    pub(super) fn record(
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
