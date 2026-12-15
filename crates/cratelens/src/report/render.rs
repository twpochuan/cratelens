use super::{Format, Location, Report, Severity};
use serde_json::{Value, json};
use std::fmt::Write as _;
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
        if let Some(c) = &run.compiler {
            writeln!(
                out,
                "- {} host {} (rustc {})",
                quote(scenario),
                quote(&c.host),
                quote(&c.release)
            )?;
        }
        if let Some(c) = &run.configuration {
            let tick = if markdown { "`" } else { "" };
            writeln!(
                out,
                "- {} configuration {tick}profile={} target={} features={} all_features={} no_default_features={}{tick}",
                quote(scenario),
                quote(&c.profile),
                quote(&c.target),
                quote(&c.requested_features.join(",")),
                c.all_features,
                c.no_default_features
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
    if let Some(changes) = &r.comparison {
        writeln!(out, "{}", crate::compare::summary(changes, false))?;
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
        "PASS" if r.rule_ids.is_empty() => {
            "Policy loaded with no rule IDs. See 'cratelens help rules' to add a rule."
        }
        "OBSERVED" => {
            "No policy applied. Look for cratelens.toml at the workspace root or see 'cratelens init --help'."
        }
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

pub(super) fn markdown(r: &Report, mut out: impl Write) -> io::Result<()> {
    if let Some(changes) = &r.comparison {
        writeln!(out, "{}", crate::compare::summary(changes, true))?;
    }
    writeln!(out, "## CrateLens {}\n", r.verdict)?;
    for (name, run) in &r.scenarios {
        writeln!(
            out,
            "- Scenario `{}`: {} (`{}`)",
            escape(name),
            run.verdict,
            escape(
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
                "- {} ({} to {}): {} observed, {} allowed, {} open ({}) in {}",
                escape(&w.rule),
                escape(&w.key.source),
                escape(&w.key.target),
                w.observed,
                w.allowed,
                w.open,
                w.status,
                escape(&w.scenario)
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
                "- Usage roots for `{}` in `{}`: `{}`",
                escape(rule),
                escape(scenario),
                escape(&serde_json::to_string(roots)?)
            )?;
        }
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
        if let Some(name) = &f.scenario {
            result["properties"]["scenario"] = json!(name);
        }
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
        "properties":{"analysisScope":r.analysis_scope,"configuration":r.execution.configuration,"compiler":r.execution.compiler,
        "units":r.execution.units,"inactiveItems":r.execution.inactive_items,"inactiveItemsTruncated":r.execution.inactive_items_truncated,
        "verdict":r.verdict,"gating":r.gating,"waiverCounts":r.waiver_counts,"checkedSha":r.execution.checked_sha,"usageRoots":r.execution.usage_roots,"scenarios":r.scenarios,"comparison":r.comparison},"results":results}]})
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
