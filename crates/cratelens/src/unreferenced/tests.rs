use super::*;
use crate::judge::{Declaration, Identity};

// Give the small graph fixtures distinct local indices.
fn index(symbol: &str) -> u32 {
    symbol
        .bytes()
        .fold(0u32, |n, b| n.wrapping_mul(31).wrapping_add(b.into()))
}

fn declaration(unit: &str, symbol: &str, entry: bool) -> Reference {
    Reference {
        kind: "definition".into(),
        unit: unit.into(),
        target_unit: unit.into(),
        target: symbol.into(),
        source: symbol.into(),
        target_index: index(symbol),
        source_index: index(symbol),
        usage: Some(Declaration {
            candidate: true,
            roots: if entry { vec!["entry".into()] } else { vec![] },
            ..Default::default()
        }),
        file: "src/lib.rs".into(),
        line: 2,
        column: 1,
        ..Default::default()
    }
}

fn call(unit: &str, source: &str, target_unit: &str, target: &str) -> Reference {
    Reference {
        kind: "call".into(),
        unit: unit.into(),
        source: source.into(),
        source_index: index(source),
        target_index: index(target),
        target_unit: target_unit.into(),
        target: target.into(),
        ..Default::default()
    }
}

#[test]
fn foreign_dispatch_depends_on_the_reachable_workspace_receiver() {
    let rule = Rule::default();
    let mut refs = vec![
        declaration("app", "app::main", true),
        declaration("domain", "domain::Live", false),
        declaration("domain", "domain::Dead", false),
        declaration("contracts", "contracts::Trait::dispatch", false),
        call("app", "app::main", "domain", "domain::Live"),
    ];
    for (method, owner) in [
        ("app::live_impl", Some(("domain", "domain::Live"))),
        ("app::dead_impl", Some(("domain", "domain::Dead"))),
        ("app::foreign_impl", Some(("std", "std::Foreign"))),
        ("app::non_adt_impl", None),
    ] {
        let mut implementation = declaration("app", method, false);
        let d = implementation.usage.as_mut().unwrap();
        d.owner_type = owner.map(|(u, n)| (u.into(), index(n)));
        d.trait_member = Some(("contracts".into(), index("contracts::Trait::dispatch")));
        refs.push(implementation);
    }
    let observed = observe(&rule, &refs);
    let dead: BTreeSet<_> = observed
        .findings(&rule, &observed.reached)
        .into_iter()
        .map(|f| f.target)
        .collect();
    assert_eq!(
        dead,
        BTreeSet::from(["app::dead_impl".into(), "domain::Dead".into()])
    );
    for method in ["app::foreign_impl", "app::non_adt_impl"] {
        assert!(observed.roots[method].contains("potential-external-trait-dispatch"));
    }
    assert!(!observed.roots.contains_key("app::live_impl"));
}

#[test]
fn test_units_contribute_neither_candidates_nor_edges_when_excluded() {
    let mut test = declaration("tests", "tests::case", false);
    test.usage.as_mut().unwrap().roots.push("test".into());
    test.test_unit = true;
    let mut test_call = call("tests", "tests::case", "app", "app::used_by_test");
    test_call.test_unit = true;
    let refs = [
        declaration("app", "app::used_by_test", false),
        test,
        test_call,
    ];
    let rule: Rule = toml::from_str("").unwrap();
    let with_tests = observe(&rule, &refs);
    assert!(with_tests.findings(&rule, &with_tests.reached).is_empty());
    let rule: Rule = toml::from_str("include_tests = false").unwrap();
    let production = observe(&rule, &refs);
    let findings = production.findings(&rule, &production.reached);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].target, "app::used_by_test");
    assert!(production.roots.is_empty());
}

#[test]
fn uses_only_paths_present_together_in_a_compilation() {
    let rule = Rule {
        from: "domain::unused".into(),
        ..Default::default()
    };
    let observations = [("debug", true), ("optimized", false)].map(|(unit, first)| {
        let mut refs = vec![
            declaration(unit, "app::main", true),
            declaration(unit, "domain::bridge", false),
            declaration(unit, "domain::unused", false),
        ];
        refs.push(if first {
            call(unit, "app::main", unit, "domain::bridge")
        } else {
            call(unit, "domain::bridge", unit, "domain::unused")
        });
        observe(&rule, &refs)
    });
    let reached = observations
        .iter()
        .flat_map(|o| o.reached.iter().cloned())
        .collect();
    for observation in observations {
        assert_eq!(observation.findings(&rule, &reached).len(), 1);
    }
}

#[test]
fn cross_crate_use_matches_the_compiler_unit_and_traverses_outside_the_selection() {
    let rule = Rule {
        from: "domain::api".into(),
        ..Default::default()
    };
    let mut refs = vec![
        declaration("app", "app::main", true),
        declaration("linked", "domain::api", false),
        call("app", "app::main", "app", "app::bridge"),
        call("app", "app::bridge", "unrelated", "domain::api"),
    ];
    let initial = observe(&rule, &refs);
    assert_eq!(initial.findings(&rule, &initial.reached).len(), 1);
    refs.push(call("app", "app::bridge", "linked", "domain::api"));
    let observed = observe(&rule, &refs);
    assert!(observed.findings(&rule, &observed.reached).is_empty());
}

#[test]
fn an_exact_macro_root_follows_the_same_site_and_its_edges() {
    let name = "lib::emit";
    let rule = Rule {
        roots: vec![name.into()],
        ..Default::default()
    };
    let producer = |unit, raw, line| {
        let mut r = declaration(unit, raw, false);
        r.categories.1 = "macro".into();
        r.usage.as_mut().unwrap().written_macro = true;
        r.target_key = Identity::Shadowed(name.into());
        r.line = line;
        r
    };
    let normal = producer("lib", name, 2);
    let mut refs = vec![
        producer("harness", name, 1),
        producer("harness", "lib::emit#1", 2),
        declaration("harness", "lib::dependency", false),
        call("harness", "lib::emit#1", "harness", "lib::dependency"),
        normal.clone(),
    ];
    let mut run = observe(&rule, &refs);
    let global = run.reached.clone();
    let gaps = Observation::reconcile([&mut run].into_iter(), &rule.id, &global);
    assert!(gaps.is_empty());
    assert!(run.roots.contains_key("lib::emit#1"));
    let dead = run.findings(&rule, &global);
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].location.as_ref().unwrap().line, 1);

    // A generated namesake at that line cannot anchor the written site.
    let mut generated = refs.clone();
    generated
        .last_mut()
        .unwrap()
        .usage
        .as_mut()
        .unwrap()
        .written_macro = false;
    let mut run = observe(&rule, &generated);
    let gaps = Observation::reconcile([&mut run].into_iter(), &rule.id, &global);
    assert_eq!(gaps.len(), 1);

    // A different scenario can prove the declaration, but its build
    // alone cannot establish the conditional dependency in the first.
    refs.pop();
    let mut runs = [observe(&rule, &refs), observe(&rule, &[normal])];
    let gaps = Observation::reconcile(runs.iter_mut(), &rule.id, &BTreeSet::new());
    assert_eq!(gaps.len(), 1);
    assert!(
        runs.iter()
            .all(|run| run.uncertain && run.findings(&rule, &BTreeSet::new()).is_empty())
    );
}

#[test]
fn a_possible_import_only_matters_when_it_can_change_a_selected_absence() {
    let rule = Rule {
        from: "app::produce".into(),
        include_tests: false,
        ..Default::default()
    };
    let source = "app::main";
    let target = "app::produce";
    let mut chain = vec![
        declaration("app", source, true),
        declaration("app", target, false),
        call("app", source, "app", "macro"),
        call("app", "alias", "app", "macro"),
        call("app", "leaf", "app", target),
    ];
    chain[2].possible_route = vec![("app".into(), index("alias"))];
    chain[3].possible_route = vec![("app".into(), index("leaf"))];
    let mut unknown = observe(&rule, &chain);
    assert!(!unknown.reached.contains(&item_key(&chain[1])));
    let gaps = Observation::reconcile([&mut unknown].into_iter(), &rule.id, &BTreeSet::new());
    assert_eq!(gaps.len(), 1);
    assert!(unknown.uncertain && unknown.findings(&rule, &BTreeSet::new()).is_empty());

    // A test-only edge cannot introduce uncertainty in production.
    chain[2].test_unit = true;
    let mut dead = observe(&rule, &chain);
    assert!(Observation::reconcile([&mut dead].into_iter(), &rule.id, &BTreeSet::new()).is_empty());
    assert_eq!(dead.findings(&rule, &BTreeSet::new()).len(), 1);

    // Either kind of declaration can have a proven use in another build.
    chain[2].test_unit = false;
    for written in [false, true] {
        if written {
            chain[1].categories.1 = "macro".into();
            chain[1].usage.as_mut().unwrap().written_macro = true;
        }
        let unknown = observe(&rule, &chain);
        let definite = observe(
            &rule,
            &[
                chain[0].clone(),
                chain[1].clone(),
                call("app", source, "app", target),
            ],
        );
        let global = definite.reached.clone();
        let mut runs = [unknown, definite];
        assert!(Observation::reconcile(runs.iter_mut(), &rule.id, &global).is_empty());
        assert!(
            runs.iter()
                .all(|run| !run.uncertain && run.findings(&rule, &global).is_empty())
        );
    }
}

#[test]
fn an_uncertain_inherited_route_cannot_prove_use_or_absence() {
    let rule = Rule::default();
    let mut child = declaration("lib", "lib::Child", false);
    child.publishable_api = true;
    child
        .usage
        .as_mut()
        .unwrap()
        .roots
        .push("publishable-api".into());
    let mut implementation = declaration("lib", "lib::get", false);
    let item = implementation.usage.as_mut().unwrap();
    item.trait_member = Some(("lib".into(), index("lib::Parent::get")));
    item.exposed_by = Some(index("lib::Parent::get"));
    let mut root = declaration("lib", "lib", false);
    root.kind = "module".into();
    let d = root.usage.as_mut().unwrap();
    d.candidate = false;
    d.parents.push(crate::judge::Parent {
        child: ("lib".into(), child.target_index),
        member: ("lib".into(), implementation.target_index),
        proven: false,
    });
    // Isolate the inherited edge. An ordinary local dispatch route
    // or an explicit call can independently prove the same use.
    let mut refs = vec![
        root,
        child,
        implementation,
        call("lib", "lib::get", "lib", "lib::helper"),
        declaration("lib", "lib::helper", false),
        declaration("lib", "lib::unused", false),
    ];
    for uncertain in [true, false] {
        let mut run = observe(&rule, &refs);
        let reached = run.reached.clone();
        let gaps = Observation::reconcile([&mut run].into_iter(), &rule.id, &reached);
        assert_eq!(run.uncertain, uncertain);
        assert_eq!(gaps.len(), usize::from(uncertain));
        let dead = run.findings(&rule, &reached);
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].target, "lib::unused");
        refs.push(call("lib", "lib::Child", "lib", "lib::get"));
    }
}
