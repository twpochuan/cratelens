use super::{Report, Severity};
use std::io::{self, Write};

pub(super) fn text(r: &Report, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "{}", r.verdict)?;
    if let Some(c) = &r.execution.configuration {
        writeln!(
            out,
            "configuration profile={} target={} features={} all_features={} no_default_features={}",
            c.profile,
            c.target,
            c.requested_features.join(","),
            c.all_features,
            c.no_default_features
        )?;
    }
    for u in &r.execution.units {
        writeln!(out, "unit {u}")?;
    }
    for error in &r.configuration_errors {
        writeln!(out, "{error}")?;
    }
    for d in r.coverage.gaps.iter().chain(&r.coverage.exclusions) {
        writeln!(out, "{}: {}", d.code, d.detail)?;
    }
    for f in &r.findings {
        if let Some(l) = &f.location {
            write!(out, "{}:{}:{} ", l.file, l.line, l.column)?;
        }
        writeln!(
            out,
            "[{}] {} -> {} ({}) {}",
            f.rule, f.source, f.target, f.kind, f.reason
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
                hop.source,
                hop.target,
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
                "allowance [{}] {} -> {}: observed={} allowed={} open={} ({})",
                w.rule, w.key.source, w.key.target, w.observed, w.allowed, w.open, w.status
            )?;
        }
    }
    Ok(())
}
