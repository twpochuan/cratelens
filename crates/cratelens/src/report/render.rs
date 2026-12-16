mod sarif;

use super::{Format, Report, Severity};
use crate::compare::code_span;
use std::io::{self, Write};

fn scope(r: &Report, out: &mut impl Write, markdown: bool) -> io::Result<()> {
    if r.execution.configuration.is_none() && r.scenarios.is_empty() {
        return Ok(());
    }
    writeln!(out, "{}", r.analysis_scope)?;
    for (scenario, run) in std::iter::once(("selected", &r.execution)).chain(
        r.scenarios
            .iter()
            .map(|(name, run)| (name.as_str(), &run.execution)),
    ) {
        let quote = |s: &str| if markdown { escape(s) } else { s.to_owned() };
        let scenario = if markdown {
            escape_label(scenario)
        } else {
            scenario.to_owned()
        };
        if let Some(c) = &run.compiler {
            writeln!(
                out,
                "- {} host {} (rustc {})",
                scenario,
                quote(&c.host),
                quote(&c.release)
            )?;
        }
        if let Some(c) = &run.configuration {
            let config = format!(
                "profile={} target={} features={} all_features={} no_default_features={}",
                c.profile,
                c.target,
                c.requested_features.join(","),
                c.all_features,
                c.no_default_features
            );
            writeln!(
                out,
                "- {} configuration {}",
                scenario,
                if markdown { code_span(&config) } else { config }
            )?;
        }
        let mut locations = std::collections::BTreeSet::new();
        let samples = run
            .inactive_items
            .iter()
            .filter(|s| locations.insert((&s.file, s.line, s.column)))
            .take(2);
        for sample in samples {
            writeln!(
                out,
                "- Inactive cfg ({}) at {}:{}:{} in {}",
                sample.condition,
                quote(&sample.file),
                sample.line,
                sample.column,
                quote(&sample.unit)
            )?;
        }
        if run.inactive_items.len() > locations.len() {
            writeln!(
                out,
                "- See the JSON report for more inactive cfg samples{}.",
                if run.inactive_items_truncated {
                    " (truncated)"
                } else {
                    ""
                }
            )?;
        }
    }
    writeln!(out)
}

pub(super) fn text(r: &Report, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "{}", r.verdict)?;
    if let Some(notice) = r.policy_notice() {
        writeln!(out, "{notice}")?;
    }
    if let Some(changes) = &r.comparison {
        writeln!(out, "{}", crate::compare::summary(changes, false, None))?;
    }
    for (name, run) in &r.scenarios {
        writeln!(
            out,
            "scenario {name}: {} ({})",
            run.verdict,
            run.execution
                .scenario
                .as_deref()
                .unwrap_or("configuration unavailable")
        )?;
    }
    scope(r, &mut out, false)?;
    if r.comparison.is_none() {
        for error in &r.configuration_errors {
            writeln!(out, "{error}")?;
        }
    }
    let gaps = r.coverage.gaps.iter().filter(|_| r.comparison.is_none());
    for d in gaps.chain(&r.coverage.exclusions) {
        writeln!(out, "{}: {}", d.code, d.detail)?;
    }
    for f in &r.findings {
        if let Some(name) = &f.scenario {
            write!(out, "[{name}] ")?;
        }
        if let Some(l) = &f.location {
            write!(out, "{}:{}:{} ", l.file, l.line, l.column)?;
        }
        let (from, to) = f.display();
        writeln!(
            out,
            "[{}] {} -> {} ({}) {}",
            f.rule, from, to, f.kind, f.reason
        )?;
        if !f.allowed_from.is_empty() {
            writeln!(out, "  allowed from: {}", f.allowed_from.join(", "))?;
        }
        if !f.via.is_empty() {
            writeln!(out, "  bindings: {}", f.via.join(", "))?;
        }
        if f.severity == Severity::Warning {
            writeln!(out, "  severity: warning")?;
        }
        for l in &f.related {
            writeln!(out, "  {} at {}:{}:{}", l.message, l.file, l.line, l.column)?;
        }
        for hop in &f.hops {
            writeln!(
                out,
                "  {} -> {} ({} references at {}:{}:{})",
                hop.paths.source,
                hop.paths.target,
                hop.count,
                hop.location.file,
                hop.location.line,
                hop.location.column
            )?;
        }
    }
    for w in &r.waiver_counts {
        if w.allowed > 0 || w.open > 1 {
            writeln!(
                out,
                "allowance [{}] {} -> {}: observed={} allowed={} open={} ({}) in {}",
                w.rule,
                w.key.source,
                w.key.target,
                w.observed,
                w.allowed,
                w.open,
                w.status,
                w.scenario
            )?;
        }
    }
    for (scenario, execution) in std::iter::once(("selected", &r.execution)).chain(
        r.scenarios
            .iter()
            .map(|(name, run)| (name.as_str(), &run.execution)),
    ) {
        for (rule, roots) in &execution.usage_roots {
            writeln!(
                out,
                "usage roots [{rule}] ({scenario}): {}",
                serde_json::to_string(roots)?
            )?;
        }
    }
    for u in &r.execution.units {
        writeln!(out, "unit {u}")?;
    }
    let gap = |code: &str| r.coverage.gaps.iter().any(|d| d.code == code);
    let hint = match r.verdict {
        "CONFIG_ERROR" => {
            "See 'cratelens help config' for policy syntax or 'cratelens check --help' for options."
        }
        "INCOMPLETE" if gap("toolchain_mismatch") => {
            "Run 'cratelens doctor' and see 'cratelens doctor --help' for setup."
        }
        "INCOMPLETE" if gap("compile_failed") => {
            "Check the failing build with the analysis compiler. See 'cratelens check --help'."
        }
        "INCOMPLETE" if gap("unowned_module") => {
            "Review module ownership. See 'cratelens help rules' for an example."
        }
        "INCOMPLETE" => {
            "Resolve the coverage gaps and retry. See 'cratelens check --help' for recovery."
        }
        _ => return Ok(()),
    };
    writeln!(out, "{hint}")?;
    Ok(())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('\\', "&#92;")
        .replace('`', "&#96;")
        .replace('[', "&#91;")
        .replace(']', "&#93;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

// A pattern such as *test*.rs must remain distinct from test.rs after rendering.
fn escape_label(s: &str) -> String {
    escape(s)
        .replace('*', r"\*")
        .replace('_', r"\_")
        .replace('~', r"\~")
}

pub(super) fn markdown(r: &Report, mut out: impl Write) -> io::Result<()> {
    let notice = r.policy_notice();
    if let Some(changes) = &r.comparison {
        writeln!(
            out,
            "{}",
            crate::compare::summary(changes, true, notice.as_deref())
        )?;
    }
    writeln!(out, "## CrateLens {}\n", r.verdict)?;
    if r.comparison.is_none()
        && let Some(notice) = notice
    {
        writeln!(out, "{notice}\n")?;
    }
    for (name, run) in &r.scenarios {
        writeln!(
            out,
            "- Scenario {}: {} ({})",
            code_span(name),
            run.verdict,
            code_span(
                run.execution
                    .scenario
                    .as_deref()
                    .unwrap_or("configuration unavailable")
            )
        )?;
    }
    if !r.scenarios.is_empty() {
        writeln!(out)?;
    }
    scope(r, &mut out, true)?;
    if r.comparison.is_none() {
        for e in &r.configuration_errors {
            writeln!(out, "- Configuration error: {}", escape(e))?;
        }
    }
    let gaps = r.coverage.gaps.iter().filter(|_| r.comparison.is_none());
    for d in gaps.chain(&r.coverage.exclusions) {
        writeln!(
            out,
            "- {}: {}",
            escape(&d.code),
            crate::compare::gap_detail(&d.code, &d.detail, true)
        )?;
    }
    if !r.findings.is_empty() {
        writeln!(
            out,
            "| Rule | Source | Target | Location | Evidence |\n|---|---|---|---|---|"
        )?;
        for f in &r.findings {
            let place = f
                .location
                .as_ref()
                .map(|l| format!("{}:{}:{}", l.file, l.line, l.column))
                .unwrap_or_default();
            let mut details = vec![format!("{:?} ({}) {}", f.severity, f.kind, f.reason)];
            if let Some(name) = &f.scenario {
                details.push(format!("Scenario {name}"));
            }
            if !f.allowed_from.is_empty() {
                details.push(format!("Allowed from {}", f.allowed_from.join(", ")));
            }
            if !f.via.is_empty() {
                details.push(format!("Bindings {}", f.via.join(", ")));
            }
            for l in &f.related {
                details.push(format!(
                    "{} at {}:{}:{}",
                    l.message, l.file, l.line, l.column
                ));
            }
            let (from, to) = f.display();
            writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                escape_label(&f.rule),
                escape_label(from),
                escape_label(to),
                escape_label(&place),
                details
                    .iter()
                    .map(|s| escape_label(s))
                    .collect::<Vec<_>>()
                    .join("<br>")
            )?;
            for hop in &f.hops {
                writeln!(
                    out,
                    "| | {} | {} | {}:{}:{} | {} references |",
                    escape_label(&hop.paths.source),
                    escape_label(&hop.paths.target),
                    escape_label(&hop.location.file),
                    hop.location.line,
                    hop.location.column,
                    hop.count
                )?;
            }
        }
        writeln!(out)?;
    }
    for w in &r.waiver_counts {
        if w.allowed > 0 || w.open > 1 {
            writeln!(
                out,
                "- {} ({} to {}): {} observed, {} allowed, {} open ({}) in {}",
                code_span(&w.rule),
                code_span(&w.key.source),
                code_span(&w.key.target),
                w.observed,
                w.allowed,
                w.open,
                w.status,
                code_span(&w.scenario)
            )?;
        }
    }
    for (scenario, execution) in std::iter::once(("selected", &r.execution)).chain(
        r.scenarios
            .iter()
            .map(|(name, run)| (name.as_str(), &run.execution)),
    ) {
        for (rule, roots) in &execution.usage_roots {
            writeln!(
                out,
                "- Usage roots for {} in {}: {}",
                code_span(rule),
                code_span(scenario),
                code_span(&serde_json::to_string(roots)?)
            )?;
        }
    }
    Ok(())
}

fn json(r: &Report, mut out: impl Write) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut out, r)?;
    writeln!(out)
}

impl Report {
    pub fn write(&self, format: Format, mut writer: impl Write) -> io::Result<()> {
        match format {
            Format::Text => text(self, writer),
            Format::Markdown => markdown(self, writer),
            Format::Json => json(self, writer),
            Format::Sarif => {
                // Two runs can share revisions, rule IDs and verdicts while checking
                // different selectors, coverage requirements or local inputs.
                use sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                markdown(self, &mut hash)?;
                let summary = format!("{:x}", hash.finalize_reset());
                {
                    let mut buffer = io::BufWriter::new(&mut hash);
                    json(self, &mut buffer)?;
                    buffer.flush()?;
                }
                let sarif = sarif::document(self, summary, format!("{:x}", hash.finalize()));
                serde_json::to_writer_pretty(&mut writer, &sarif)?;
                writeln!(writer)
            }
        }
    }
}
