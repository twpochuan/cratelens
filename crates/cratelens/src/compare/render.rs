use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;

fn safe(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '`' => "&#96;".into(),
            '@' => "&#64;".into(),
            '[' => "&#91;".into(),
            ']' => "&#93;".into(),
            '\\' => "&#92;".into(),
            c if c.is_control() => " ".into(),
            c => c.to_string(),
        })
        .collect()
}

// Keep Cargo feature names such as _fast_ literal when a reader copies the
// diagnostic command from a rendered check, comparison or job summary.
pub(crate) fn gap_detail(code: &str, detail: &str, markdown: bool) -> String {
    // Older diagnostics can end with arbitrary multiline project text.
    if code == "compile_failed"
        && let Some((message, command)) = detail.rsplit_once("\n  ")
        && matches!(
            message.lines().last(),
            Some(
                "For full diagnostics with rustup at the workspace root, run"
                    | "For full diagnostics with rustup in a disposable copy (Cargo will create a lockfile), run"
            )
        )
        && command.starts_with("rustup run ")
        && command.contains(" cargo check --workspace --all-targets --keep-going --profile ")
        && !command.chars().any(char::is_control)
    {
        let tick = if markdown { "`" } else { "" };
        format!("{}\n  {tick}{}{tick}", safe(message), safe(command))
    } else {
        safe(detail)
    }
}

fn field(v: &Value, k: &str) -> String {
    safe(v[k].as_str().unwrap_or(""))
}
fn severity(finding: &Value) -> &'static str {
    match finding["severity"].as_str() {
        Some("warning") => " (warning)",
        Some("error") => " (error)",
        _ => "",
    }
}
fn lines(out: &mut String, v: &Value, group: &str) {
    for change in v[group].as_array().into_iter().flatten() {
        writeln!(
            out,
            "- {} {} `{}`",
            group,
            field(change, "change"),
            field(change, "id")
        )
        .unwrap();
        for side in ["before", "after"] {
            if !change[side].is_null() {
                writeln!(out, "  - {side} `{}`", safe(&change[side].to_string())).unwrap();
            }
        }
    }
}
fn increased(row: &Value) -> bool {
    row["before_complete"] == true
        && row["after_unavailable"].is_null()
        && row["change"] != "policy_unknown"
        && row["change"] != "identity_changed"
        && row["after"]["open"].as_u64() > row["before"]["open"].as_u64()
}

fn number(row: &Value, side: &str, key: &str) -> String {
    let n = &row[side][key];
    if key == "allowed" {
        if row[format!("{side}_allowed_known")] == true {
            return n.to_string();
        }
    } else if let Some(status) = row[format!("{side}_unavailable")].as_str() {
        return safe(status);
    } else if row[format!("{side}_complete")] == true {
        return n.to_string();
    } else if n.as_u64().is_some_and(|n| n > 0) {
        return format!("at least {n}");
    }
    "unknown".into()
}

fn counts(out: &mut String, v: &Value, increases: bool) {
    for row in v["counts"].as_array().into_iter().flatten() {
        let change = field(row, "change");
        if increased(row) != increases {
            continue;
        }
        writeln!(
            out,
            "- {} `{}`{} in `{}`: `{}` → `{}` ({}) from origin `{}` (open {} → {}, observed {} → {}, allowed {} → {})",
            change,
            field(row, "rule"),
            severity(&row["witness"]),
            field(row, "scenario"),
            field(&row["key"], "source"),
            field(&row["key"], "target"),
            field(&row["key"], "kind"),
            field(&row["key"], "origin"),
            number(row, "before", "open"),
            number(row, "after", "open"),
            number(row, "before", "observed"),
            number(row, "after", "observed"),
            number(row, "before", "allowed"),
            number(row, "after", "allowed")
        )
        .unwrap();
        if change == "coverage_changed" && !increases {
            out.push_str("  - Coverage changed. Compare the same build on both sides.\n");
        }
        let f = &row["witness"];
        if !f.is_null() {
            write!(
                out,
                "  - Representative {} evidence",
                field(row, "witness_side")
            )
            .unwrap();
            if !field(f, "reason").is_empty() {
                write!(out, " — {}", field(f, "reason")).unwrap();
            }
            let location = &f["location"];
            if location.is_object() {
                write!(
                    out,
                    " at `{}:{}:{}`",
                    field(location, "file"),
                    location["line"],
                    location["column"]
                )
                .unwrap();
            }
            if let Some(index) = f["finding_index"].as_u64() {
                write!(
                    out,
                    " (matching edge, see findings[{index}] for the {}-hop cycle)",
                    f["hop_count"]
                )
                .unwrap();
            }
            out.push('\n');
        }
    }
}

fn diagnostics(out: &mut String, v: &Value, markdown: bool) -> String {
    let mut details = String::new();
    for (kind, name) in [
        ("configuration_errors", "Configuration errors"),
        ("gaps", "Coverage gaps"),
    ] {
        let messages = |key: &str| {
            v[key]
                .as_array()
                .into_iter()
                .flatten()
                .map(|item| {
                    if let Some(error) = item.as_str() {
                        format!("Configuration error: {}", safe(error))
                    } else {
                        format!(
                            "{}: {}",
                            field(item, "code"),
                            gap_detail(
                                item["code"].as_str().unwrap_or(""),
                                item["detail"].as_str().unwrap_or(""),
                                markdown,
                            )
                        )
                    }
                })
                .collect::<BTreeSet<_>>()
        };
        let base = messages(&format!("base_{kind}"));
        let head = messages(kind);
        if base.is_empty() && head.is_empty() {
            continue;
        }
        writeln!(
            out,
            "- {name}: {} base, {} head, {} new.",
            base.len(),
            head.len(),
            head.difference(&base).count()
        )
        .unwrap();
        // Keep both sides visible in short PR previews, even after a large failure.
        let mut show = |side: &str, message: &str, first: bool| {
            if first {
                let end = message.floor_char_boundary(500);
                if end == message.len() {
                    writeln!(out, "- {side} — {message}").unwrap();
                    return;
                }
                // Never cut a copyable command in half in a short preview.
                let preview = message[..end].lines().next().unwrap_or_default();
                writeln!(out, "- {side} — {preview}… See full details below.").unwrap();
            }
            writeln!(details, "- {side} — {message}").unwrap();
        };
        for (i, m) in head.difference(&base).enumerate() {
            show("Head", m, i == 0);
        }
        for (i, m) in head.intersection(&base).enumerate() {
            show("Base and head", m, i == 0);
        }
        for (i, m) in base.difference(&head).enumerate() {
            show("Base", m, i == 0);
        }
    }
    details
}

pub(crate) fn summary(v: &Value, markdown: bool, notice: Option<&str>) -> String {
    let mut out = String::from("## Policy, waivers and scope\n\n");
    writeln!(
        out,
        "CrateLens {} → {}.\n",
        field(v, "base_verdict"),
        field(v, "verdict")
    )
    .unwrap();
    if let Some(notice) = notice {
        writeln!(out, "{notice}\n").unwrap();
    }
    if matches!(
        v["base_verdict"].as_str(),
        Some("CONFIG_ERROR" | "INCOMPLETE")
    ) {
        out.push_str(
            "The baseline check failed. The current verdict cannot establish an improvement.\n\n",
        );
    }
    if v["initial_adoption"] == true {
        out.push_str("Initial policy adoption. No gated baseline is available.\n\n");
    }
    if v["base_analyzer_version"].is_string()
        && v["analyzer_version"].is_string()
        && v["base_analyzer_version"] != v["analyzer_version"]
    {
        writeln!(
            out,
            "Analyzer changed from `{}` to `{}`. This can affect the findings.\n",
            field(v, "base_analyzer_version"),
            field(v, "analyzer_version")
        )
        .unwrap();
    }
    if v["base_rust_evidence_version"] != v["rust_evidence_version"] {
        out.push_str("Rust evidence keys changed. Review both reports and recheck previous waivers. An unmatched key cannot show that a reference appeared or disappeared.\n\n");
    }
    let changes = |k: &str| v[k].as_array().map_or(0, Vec::len);
    for (kind, label) in [
        ("rules", "Rules"),
        ("waivers", "Waivers"),
        ("scenarios", "Scenarios"),
        ("scope", "Execution scopes"),
    ] {
        let count = changes(kind);
        if count > 0 {
            writeln!(out, "- {label} with changes: {count}").unwrap();
        }
    }
    let grants = v["waivers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|change| {
            change["after"]["count"].as_u64().unwrap_or(0)
                > change["before"]["count"].as_u64().unwrap_or(0)
        })
        .count();
    if grants != 0 {
        writeln!(
            out,
            "- New or increased waiver allowances: {grants}. Review each change."
        )
        .unwrap();
    }
    if v["coverage_policy"]["before"] != v["coverage_policy"]["after"] {
        out.push_str("- Required coverage changed.\n");
    }
    let more = v["counts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| increased(row))
        .count();
    if more != 0 {
        writeln!(out, "Evidence keys with more open findings: {more}.\n").unwrap();
    }
    let details = diagnostics(&mut out, v, markdown);
    if v["policy_history_complete"] == false {
        out.push_str("Full policy history is unavailable for this comparison.\n\n");
    }
    out.push_str("\n## New or increased findings\n\n");
    counts(&mut out, v, true);
    out.push_str("\n## Policy changes\n\n");
    for section in ["rules", "waivers", "scenarios"] {
        lines(&mut out, v, section);
    }
    if v["coverage_policy"]["before"] != v["coverage_policy"]["after"] {
        writeln!(
            out,
            "- Required coverage changed from `{}` to `{}`.",
            safe(&v["coverage_policy"]["before"].to_string()),
            safe(&v["coverage_policy"]["after"].to_string())
        )
        .unwrap();
    }
    out.push_str("\n## Coverage and verdict\n\n");
    out.push_str(&details);
    for row in v["scope"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "- Execution scope {} `{}`",
            field(row, "change"),
            field(row, "id")
        )
        .unwrap();
        if row["before"]["exclusions"] != row["after"]["exclusions"]
            && ["before", "after"].iter().any(|s| {
                row[*s]["exclusions"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())
            })
        {
            writeln!(
                out,
                "  - Exclusions `{}` → `{}`",
                safe(&row["before"]["exclusions"].to_string()),
                safe(&row["after"]["exclusions"].to_string())
            )
            .unwrap();
        }
    }
    out.push_str("\n## Other finding and waiver changes\n\n");
    if v["counts"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|row| row["change"] == "evidence_changed")
    {
        out.push_str("Fewer references were observed. An inactive inline cfg can also hide a reference. Review the source change.\n\n");
    }
    counts(&mut out, v, false);
    for row in v["health"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "- `{}`{} {}: {}",
            field(row, "rule"),
            severity(row),
            field(row, "kind"),
            field(row, "reason")
        )
        .unwrap();
    }
    out
}
