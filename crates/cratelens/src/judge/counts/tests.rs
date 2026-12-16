use super::*;

#[test]
fn private_evidence_tags_keep_their_assigned_values() {
    assert_eq!(
        [
            tag::EMITTED_CFG,
            tag::PROJECTION,
            tag::NESTED_EXPANSION,
            FORWARDED_PATH,
            tag::PREDICATE,
            tag::NESTED_PREDICATE,
            RESOLVED_SUBSTITUTION,
            tag::SIBLING_POSITION,
            tag::SELECTED_BRANCH,
            tag::ORDINARY_BRANCH,
            tag::BRANCH_PATH
        ],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );
}

#[test]
fn reconcile_repeated_witnesses_in_either_unit_order() {
    for (a, b, conflict) in [
        ("aab", "abb", true),
        ("aab", "ab", false),
        ("aab", "baa", false),
        ("ab", "bc", true),
    ] {
        for units in [[a, b], [b, a]] {
            let mut counts = Counts::default();
            for unit in units {
                let mut observed = BTreeMap::new();
                for witness in unit.bytes() {
                    *observed.entry(u64::from(witness)).or_default() += 1;
                }
                counts.observe(observed);
            }
            assert_eq!(counts.conflict(), conflict, "{units:?}");
        }
    }
}

#[test]
fn compare_pairs_independently_of_input_order_and_optional_columns() {
    let first = [(0, 0), (1, 1), (0, 0)];
    for (next, conflict) in [
        ([(1, 1), (0, 0), (0, 0)], false),
        ([(0, 1), (0, 0), (1, 0)], true),
    ] {
        let mut copies = Copies::default();
        for (unit, pairs) in [first, next].into_iter().enumerate() {
            for (index, (block, guard)) in pairs.into_iter().enumerate() {
                let mut inputs = vec![
                    ((tag::SIBLING_POSITION, 0), block),
                    ((tag::PREDICATE, 0), guard),
                ];
                if unit == 0 {
                    inputs.reverse();
                    if index == 0 {
                        inputs.push(((FORWARDED_PATH, 1), 42));
                    }
                }
                copies.observe(
                    0,
                    &Rc::new(Conditional {
                        unit,
                        inputs,
                        unresolved: false,
                        label: "build".into(),
                    }),
                );
            }
        }
        assert_eq!(copies.conflict().is_some(), conflict);
    }
}

#[test]
fn compare_surviving_guards_within_shared_positions() {
    // A missing guard is not a value. It can move between two blocks
    // without proving a conflict. An unrelated block cannot hide a swap.
    let x = Some(1);
    let y = Some(2);
    for (blocks, first, next, conflict) in [
        ([0, 1, 2], [x, None, None], [None, x, None], false),
        ([0, 1, 2], [x, y, None], [y, x, None], true),
        ([0, 1, 2], [x, y, None], [x, y, None], false),
        ([0, 0, 1], [x, y, None], [y, None, None], false),
        ([0, 0, 1], [x, None, None], [None, x, None], false),
        ([0, 0, 1], [x, None, y], [None, y, x], true),
    ] {
        for units in [[first, next], [next, first]] {
            let mut copies = Copies::default();
            for (unit, guards) in units.into_iter().enumerate() {
                for (block, guard) in blocks.into_iter().zip(guards) {
                    let mut inputs = vec![((tag::SIBLING_POSITION, 0), block)];
                    inputs.extend(guard.map(|value| ((tag::PREDICATE, 0), value)));
                    copies.observe(
                        0,
                        &Rc::new(Conditional {
                            unit,
                            inputs,
                            unresolved: false,
                            label: "build".into(),
                        }),
                    );
                }
            }
            assert_eq!(copies.conflict().is_some(), conflict, "{units:?}");
        }
    }
}

#[test]
fn sparse_inputs_keep_pairs_but_do_not_impute_missing_values() {
    for (position, guard) in [
        (tag::SIBLING_POSITION, tag::PREDICATE),
        (tag::SELECTED_BRANCH, tag::PREDICATE),
        (tag::NESTED_PREDICATE, tag::EMITTED_CFG),
        (tag::ORDINARY_BRANCH, tag::PREDICATE),
        (tag::ORDINARY_BRANCH, FORWARDED_PATH),
        (tag::ORDINARY_BRANCH, tag::ORDINARY_BRANCH),
    ] {
        let a = ((position, 0), 1);
        let b = ((position, 0), 2);
        let path = u64::from(guard == tag::ORDINARY_BRANCH);
        let x = ((guard, path), 3);
        let y = ((guard, path), 4);
        let u = ((FORWARDED_PATH, 1), 5);
        for (next, conflict) in [
            ([vec![u, x, a], vec![b, y]], false),
            ([vec![u, y, a], vec![b, x]], true),
        ] {
            for shared in [false, true] {
                let mut copies = Copies::default();
                for (unit, pair) in [[vec![a, x], vec![b, y, u]], next.clone()]
                    .into_iter()
                    .enumerate()
                {
                    // Each branch can be missing independently.
                    let extra = if guard == tag::ORDINARY_BRANCH {
                        vec![a, u]
                    } else {
                        vec![u]
                    };
                    for mut inputs in pair.into_iter().chain([extra, vec![x]]) {
                        if shared {
                            inputs.push(((tag::PROJECTION, 0), 6));
                        }
                        copies.observe(
                            0,
                            &Rc::new(Conditional {
                                unit,
                                inputs,
                                unresolved: false,
                                label: "build".into(),
                            }),
                        );
                    }
                }
                assert_eq!(copies.conflict().is_some(), conflict);
            }
        }
    }
}

#[test]
fn common_inputs_within_a_group_keep_their_joint_counts() {
    // Every pair of the three inputs has identical counts. Only the
    // complete row shows the swap. Neither an optional path nor a
    // separate entry without these inputs can erase the evidence.
    for changed in [false, true] {
        for reverse in [false, true] {
            let mut copies = Copies::default();
            for unit in 0..2 {
                for n in 0..5 {
                    let mut inputs = vec![((tag::PREDICATE, 0), u64::from(n == 4))];
                    if n < 4 {
                        let (a, b) = (n / 2, n % 2);
                        let c = a ^ b ^ u64::from(changed && (unit == 0) == reverse);
                        inputs.extend([
                            ((tag::SIBLING_POSITION, 0), a),
                            ((tag::NESTED_PREDICATE, 0), b),
                            ((tag::EMITTED_CFG, 0), c),
                        ]);
                        if unit == 1 && n == 0 {
                            inputs.push(((FORWARDED_PATH, 1), 42));
                        }
                    }
                    copies.observe(
                        0,
                        &Rc::new(Conditional {
                            unit,
                            inputs,
                            unresolved: false,
                            label: "build".into(),
                        }),
                    );
                }
            }
            assert_eq!(copies.conflict().is_some(), changed);
        }
    }
}
