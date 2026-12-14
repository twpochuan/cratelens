use serde_json::Value;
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
fn counts(out: &mut String, v: &Value, increases: bool) {
    for row in v["counts"].as_array().into_iter().flatten() {
        let change = field(row, "change");
        if matches!(change.as_str(), "new" | "increased" | "allowance_reduced") != increases {
            continue;
        }
        writeln!(
            out,
            "- {} `{}`{} in `{}`: `{}` → `{}` (open {} → {}, observed {} → {}, allowed {} → {})",
            change,
            field(row, "rule"),
            severity(&row["witness"]),
            field(row, "scenario"),
            field(&row["key"], "source"),
            field(&row["key"], "target"),
            row["before"]["open"],
            row["after"]["open"],
            row["before"]["observed"],
            row["after"]["observed"],
            row["before"]["allowed"],
            row["after"]["allowed"]
        )
        .unwrap();
        if change == "coverage_changed" {
            out.push_str("  - Coverage changed. Recheck the same build before concluding the issue is fixed.\n");
        }
        let f = &row["witness"];
        if !f.is_null() {
            write!(out, "  - {}", field(f, "reason")).unwrap();
            if f["location"].is_object() {
                write!(
                    out,
                    " at `{}:{}:{}`",
                    field(&f["location"], "file"),
                    f["location"]["line"],
                    f["location"]["column"]
                )
                .unwrap();
            }
            for hop in f["hops"].as_array().into_iter().flatten() {
                write!(
                    out,
                    " · `{}` → `{}`",
                    field(hop, "source"),
                    field(hop, "target")
                )
                .unwrap();
            }
            out.push('\n');
        }
    }
}

pub(crate) fn markdown(v: &Value) -> String {
    let mut out = String::from("## Policy, waivers and scope\n\n");
    if v["initial_adoption"] == true {
        out.push_str("Initial policy adoption.\n\n");
    }
    if v["policy_history_complete"] == false {
        out.push_str("Full policy history is unavailable for this comparison.\n\n");
    }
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
    for row in v["scope"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "- Execution scope {} `{}`",
            field(row, "change"),
            field(row, "id")
        )
        .unwrap();
        if row["before"]["exclusions"] != row["after"]["exclusions"] {
            writeln!(
                out,
                "  - Exclusions `{}` → `{}`",
                safe(&row["before"]["exclusions"].to_string()),
                safe(&row["after"]["exclusions"].to_string())
            )
            .unwrap();
        }
    }
    out.push_str("\n## New or increased findings\n\n");
    counts(&mut out, v, true);
    out.push_str("\n## Other finding and waiver changes\n\n");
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
    writeln!(
        out,
        "\n## Coverage and verdict\n\nCrateLens {} → {}.",
        field(v, "base_verdict"),
        field(v, "verdict")
    )
    .unwrap();
    for row in v["scope"].as_array().into_iter().flatten() {
        for gap in row["after"]["gaps"].as_array().into_iter().flatten() {
            writeln!(out, "- `{}` {}", field(row, "id"), field(gap, "detail")).unwrap();
        }
    }
    out
}
