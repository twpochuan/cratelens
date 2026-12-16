use super::*;

#[test]
fn related_locations_do_not_spend_another_allowance() {
    let reference = Reference {
        target: "core::io::error::Error".into(),
        former_target: Some("std::io::error::Error".into()),
        occurrence: (42, 0),
        ..Reference::default()
    };
    let prior = reference
        .denied(&["std::io::**".into()], "api", "")
        .unwrap();
    let current = reference.hit("api", "");
    let mut another = current.clone();
    another.occurrence.1 += 1;
    let hits = distinct(vec![prior.clone(), current, prior, another]);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].related.len(), 1);
    assert!(hits[1].related.is_empty());
}

#[test]
fn incomplete_retains_attributed_hits_and_prefixes_respect_module_boundaries() {
    let rule = Rule {
        id: "domain".into(),
        from: "app::domain::**".into(),
        to: vec!["std::**".into()],
        reason: "Keep the domain portable".into(),
    };
    let hit = Reference {
        source: "app::domain::run".into(),
        source_module: "app::domain".into(),
        target: "core::mem::drop".into(),
        via: vec!["std::mem::drop".into()],
        kind: "path".into(),
        file: "app/src/lib.rs".into(),
        line: 4,
        column: 8,
        ..Default::default()
    };
    let rules = [rule];
    let hits = [hit];
    let mut report = crate::report::Report {
        gating: true,
        findings: direct(&rules, &hits, &mut BTreeSet::new()),
        ..Default::default()
    };
    report.finish();
    assert_eq!(report.exit_code, 1);
    report.coverage.gaps.push(crate::report::Diagnostic::parse(
        "compile_failed: missing unit",
    ));
    report.finish();
    assert_eq!((report.exit_code, report.findings.len()), (2, 1));
    assert_eq!(report.findings[0].via, ["std::mem::drop"]);
    assert!(!matches("app::domain::**", "app::domains"));
}
