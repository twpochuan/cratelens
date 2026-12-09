use super::{Format, Location, Report, Severity};
use serde_json::{Value, json};
use std::fmt::Write as _;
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

pub(super) fn markdown(r: &Report, mut out: impl Write) -> io::Result<()> {
    writeln!(out, "## CrateLens {}\n", r.verdict)?;
    if let Some(c) = &r.execution.configuration {
        writeln!(
            out,
            "Profile `{}` on `{}`. {} Cargo units observed.\n",
            escape(&c.profile),
            escape(&c.target),
            r.execution.units.len()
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
            writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                escape(&f.rule),
                escape(&f.source),
                escape(&f.target),
                escape(&place),
                details
                    .iter()
                    .map(|s| escape(s))
                    .collect::<Vec<_>>()
                    .join("<br>")
            )?;
            for hop in &f.hops {
                writeln!(
                    out,
                    "| | {} | {} | {}:{}:{} | {} references |",
                    escape(&hop.source),
                    escape(&hop.target),
                    escape(&hop.location.file),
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
                "- {} ({} to {}): {} observed, {} allowed, {} open ({})",
                escape(&w.rule),
                escape(&w.key.source),
                escape(&w.key.target),
                w.observed,
                w.allowed,
                w.open,
                w.status
            )?;
        }
    }
    for e in &r.configuration_errors {
        writeln!(out, "- Configuration error: {}", escape(e))?;
    }
    for d in r.coverage.gaps.iter().chain(&r.coverage.exclusions) {
        writeln!(out, "- {}: {}", escape(&d.code), escape(&d.detail))?;
    }
    Ok(())
}

fn uri(file: &str) -> String {
    let mut value = String::new();
    for b in file.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            value.push(b as char);
        } else {
            write!(&mut value, "%{b:02X}").expect("write to a string");
        }
    }
    value
}

fn location(l: &Location, prefix: &str) -> Value {
    let file = if prefix.is_empty() {
        l.file.clone()
    } else {
        format!("{prefix}/{}", l.file)
    };
    let mut loc = json!({"physicalLocation":{"artifactLocation":{"uri":uri(&file)},
        "region":{"startLine":l.line, "startColumn":l.column}}});
    if !l.message.is_empty() {
        loc["message"] = json!({"text":l.message});
    }
    loc
}

pub(super) fn sarif(r: &Report) -> Value {
    let mut results = Vec::new();
    for f in &r.findings {
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let mut result = json!({"ruleId":f.rule,"level":level,"message":{"text":format!("{} -> {} ({}). {}",f.source,f.target,f.kind,f.reason)}});
        result["properties"] = json!({"source":f.source,"target":f.target,"kind":f.kind,
            "origin":f.origin,"bindings":f.via,"allowedFrom":f.allowed_from,"cycleHops":f.hops});
        // File limits enumerate Git paths. Compiler and manifest locations start at the Cargo root.
        let prefix = if f.kind == "limits.file_lines" {
            ""
        } else {
            r.execution.workspace_prefix.as_deref().unwrap_or("")
        };
        if let Some(l) = &f.location {
            result["locations"] = json!([location(l, prefix)]);
        }
        let related: Vec<_> = f
            .related
            .iter()
            .chain(f.hops.iter().map(|h| &h.location))
            .enumerate()
            .map(|(index, l)| {
                let mut loc = location(l, prefix);
                loc["id"] = json!(index + 1);
                loc
            })
            .collect();
        if !related.is_empty() {
            result["relatedLocations"] = json!(related);
        }
        results.push(result);
    }
    let mut notices: Vec<_> = r
        .configuration_errors
        .iter()
        .map(|error| json!({"level":"error","message":{"text":error}}))
        .collect();
    notices.extend(
        r.coverage.gaps.iter().map(
            |d| json!({"level":"error","descriptor":{"id":d.code},"message":{"text":d.detail}}),
        ),
    );
    notices.extend(
        r.coverage.exclusions.iter().map(
            |d| json!({"level":"note","descriptor":{"id":d.code},"message":{"text":d.detail}}),
        ),
    );
    json!({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{
        "columnKind":"unicodeCodePoints",
        "tool":{"driver":{"name":"CrateLens", "version":env!("CARGO_PKG_VERSION")}},
        "invocations":[{"executionSuccessful":r.exit_code<2,"exitCode":r.exit_code,"toolExecutionNotifications":notices}],
        "properties":{"verdict":r.verdict,"gating":r.gating,"waiverCounts":r.waiver_counts,"checkedSha":r.execution.checked_sha},"results":results}]})
}

impl Report {
    pub fn write(&self, format: Format, mut writer: impl Write) -> io::Result<()> {
        match format {
            Format::Text => text(self, writer),
            Format::Markdown => markdown(self, writer),
            Format::Json | Format::Sarif => {
                if format == Format::Json {
                    serde_json::to_writer_pretty(&mut writer, self)?;
                } else {
                    serde_json::to_writer_pretty(&mut writer, &sarif(self))?;
                }
                writeln!(writer)
            }
        }
    }
}
