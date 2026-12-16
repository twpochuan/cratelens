//! Public signatures and exports are reachable without following function bodies.
use crate::judge::Reference;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Access {
    Named,
    Variant,
    Bound,
    Anonymous,
}

pub(crate) type Node<'a> = (&'a str, u32);

// Re-exports belong to the destination module, not to a callable item.
pub(super) fn owner(r: &Reference) -> Node<'_> {
    let index = if r.categories.0 == "use" {
        r.module_index
    } else {
        r.source_index
    };
    (&r.unit, index)
}

// A receiver edge can require a specific generic instantiation.
type Links<'a> = BTreeMap<Node<'a>, Vec<(Node<'a>, &'a Reference, Option<u128>)>>;

// A public receiver alone does not make a private path to a trait
// usable. Include anonymous imports that enable method lookup.
fn named<'a>(links: &Links<'a>, mut pending: Vec<Node<'a>>) -> BTreeSet<Node<'a>> {
    let mut names = BTreeSet::new();
    while let Some(node) = pending.pop() {
        if names.insert(node)
            && let Some(edges) = links.get(&node)
        {
            for &(target, edge, _) in edges {
                if edge.is_export()
                    || edge
                        .usage
                        .as_ref()
                        .is_some_and(|d| d.trait_member.is_none())
                {
                    pending.push(target);
                }
            }
        }
    }
    names
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Route<'a> {
    pub entry: Option<&'a Reference>,
    pub uncertain: bool,
}

// Keep one public entry into another workspace crate as a diagnostic witness.
// A second route to the same declaration must not consume another allowance.
pub(crate) fn exposed<'a>(
    refs: impl Iterator<Item = &'a Reference> + Clone,
    seeds: impl Iterator<Item = Node<'a>>,
    include_hidden: bool,
) -> BTreeMap<Node<'a>, Route<'a>> {
    let mut links = Links::new();
    let mut roots = Vec::new();
    let mut linked = BTreeMap::new();
    for r in refs
        .clone()
        .filter(|r| r.kind == "module" && !r.target.contains("::"))
    {
        if let Some(d) = &r.usage {
            let root = (r.target_unit.as_str(), r.target_index);
            roots.push(root);
            linked.insert(root.0, &d.linked);
        }
    }
    for r in refs {
        let target = (r.target_unit.as_str(), r.target_index);
        if let Some(d) = &r.usage {
            if d.hidden && !include_hidden {
                continue;
            }
            if r.categories.1 == "variant"
                && let Some((unit, index)) = &d.owner_type
            {
                links
                    .entry(target)
                    .or_default()
                    .push(((unit, *index), r, None));
            }
            if let Some(root) = d.inferred_in
                && let Some((unit, member)) = &d.trait_member
            {
                links
                    .entry((target.0, root))
                    .or_default()
                    .push((target, r, None));
                links
                    .entry((unit, *member))
                    .or_default()
                    .push((target, r, None));
                // An operator can dispatch on a re-exported receiver
                // without importing the trait or naming its argument.
                for (unit, index, required) in &d.receivers {
                    // Seeing an unrelated Vec is not a path to this impl.
                    if linked.contains_key(unit.as_str()) {
                        links
                            .entry((unit, *index))
                            .or_default()
                            .push((target, r, *required));
                    }
                }
            }
            for &(child, _) in &d.inherited_by {
                links
                    .entry((target.0, child))
                    .or_default()
                    .push((target, r, None));
            }
            let Some(parent) = d.exposed_by else { continue };
            let required = d
                .receivers
                .iter()
                .find(|(unit, index, _)| unit == target.0 && *index == parent)
                .and_then(|(_, _, instance)| *instance);
            links
                .entry((target.0, parent))
                .or_default()
                .push((target, r, required));
        } else if !r.restricted_trait
            && (matches!(r.kind.as_str(), "api" | "usage_export")
                || (include_hidden && matches!(r.kind.as_str(), "api_hidden" | "usage_hidden")))
        {
            links.entry(owner(r)).or_default().push((target, r, None));
        }
    }

    let names = named(&links, roots);
    let mut exposed = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut pending: VecDeque<_> = seeds
        .map(|node| (node, None, Route::default(), node.0, Access::Named))
        .collect();
    while let Some((node, instance, route, root, access)) = pending.pop_front() {
        if !seen.insert((node, instance, root, access, route.uncertain)) {
            continue;
        }
        let best = exposed.entry(node).or_insert(route);
        if best.uncertain {
            *best = route;
        }
        let Some(edges) = links.get(&node) else {
            continue;
        };
        for &(target, r, required) in edges {
            // Re-exporting a trait can expose an inferred impl only
            // when the checked compilation actually loaded its crate.
            if r.usage.is_some()
                && target.0 != node.0
                && target.0 != root
                && !linked
                    .get(root)
                    .is_some_and(|deps| deps.iter().any(|d| d == target.0))
            {
                continue;
            }
            let mut next_route = route;
            if let Some(d) = &r.usage
                && let Some((unit, index)) = &d.trait_member
                && unit == target.0
                && !names.contains(&(unit.as_str(), *index))
            {
                // Only a proven subtrait relationship exposes this specific
                // implementation without an independent import of the trait.
                let Some(&(_, proven)) = d
                    .inherited_by
                    .iter()
                    .find(|&&(child, _)| node == (target.0, child))
                else {
                    continue;
                };
                next_route.uncertain |= !proven;
            }
            // One exported variant exposes methods on its enum. It does
            // not export the fields of the other variants.
            let variant = r.usage.is_some() && r.categories.1 == "variant";
            if access == Access::Variant && variant {
                continue;
            }
            let back_to_enum = variant && (r.target_unit.as_str(), r.target_index) == node;
            if instance
                .zip(required)
                .is_some_and(|(actual, expected)| actual != expected)
            {
                continue;
            }
            next_route.entry = route.entry.or_else(|| (node.0 != target.0).then_some(r));
            // Bound arguments already supply their actual types at the
            // use site. Reopening the declaration would admit every
            // specialization of the generic default.
            let instances = match (r.trait_default, access) {
                (true, Access::Bound) => continue,
                (true, Access::Named) => None,
                _ => r.api_instances.as_ref(),
            };
            let next = if back_to_enum {
                Access::Variant
            } else if r.usage.is_none() && r.categories.1 == "trait" {
                if r.source.ends_with("::_") {
                    Access::Anonymous
                } else if r.categories.0 == "use" {
                    Access::Named
                } else {
                    Access::Bound
                }
            } else {
                Access::Named
            };
            if let Some(instances) = instances {
                pending.extend(
                    instances
                        .iter()
                        .map(|&i| (target, Some(i), next_route, root, next)),
                );
            } else {
                pending.push_back((target, None, next_route, root, next));
            }
        }
    }
    exposed
}
