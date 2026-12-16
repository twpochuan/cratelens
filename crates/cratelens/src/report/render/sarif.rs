use crate::report::{Location, Report, Severity};
use serde_json::{Value, json};
use std::fmt::Write as _;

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

pub(super) fn document(r: &Report, markdown_sha256: String, json_sha256: String) -> Value {
    let mut results = Vec::new();
    for f in &r.findings {
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let (source, target) = f.display();
        let mut result = json!({"ruleId":f.rule,"level":level,
            "message":{"text":format!("{source} -> {target} ({}). {}", f.kind, f.reason)}});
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
    if let Some(notice) = r.policy_notice() {
        notices.push(
            json!({"level":"note","descriptor":{"id":"policy_summary"},"message":{"text":notice}}),
        );
    }
    notices.extend(
        r.coverage.exclusions.iter().map(
            |d| json!({"level":"note","descriptor":{"id":d.code},"message":{"text":d.detail}}),
        ),
    );
    json!({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{
        "columnKind":"unicodeCodePoints",
        "tool":{"driver":{"name":"CrateLens", "version":env!("CARGO_PKG_VERSION")}},
        "invocations":[{"executionSuccessful":r.exit_code<2,"exitCode":r.exit_code,"toolExecutionNotifications":notices}],
        "properties":{"markdownSha256":markdown_sha256,"jsonSha256":json_sha256,
        "rustEvidenceVersion":r.rust_evidence_version,"analysisScope":r.analysis_scope,"configuration":r.execution.configuration,"compiler":r.execution.compiler,
        "units":r.execution.units,"inactiveItems":r.execution.inactive_items,"inactiveItemsTruncated":r.execution.inactive_items_truncated,
        "verdict":r.verdict,"gating":r.gating,"ruleIds":r.rule_ids,
        "requiredFiles":r.policy_snapshot.as_ref().map(|s| &s["coverage"]),
        "configuredScenarios":r.policy_snapshot.as_ref().map(|s| &s["scenarios"]),
        "waiverCounts":r.waiver_counts,"checkedSha":r.execution.checked_sha,"usageRoots":r.execution.usage_roots,"scenarios":r.scenarios,"comparison":r.comparison},"results":results}]})
}
