//! Public signatures and exports are reachable without following function bodies.
use crate::judge::{ProvidedMethod, Reference, ReturnedReceiver};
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
    let index = if r.is_export() || r.categories.0 == "use" {
        r.module_index
    } else {
        r.source_index
    };
    (&r.unit, index)
}

// A receiver edge can require a specific generic instantiation.
type Links<'a> = BTreeMap<Node<'a>, Vec<(Node<'a>, &'a Reference, Option<u128>)>>;

#[derive(Default)]
struct Factories<'a> {
    methods: BTreeMap<Node<'a>, BTreeSet<(Node<'a>, bool)>>,
    // A default has a declaration in the trait unit and zero or more providers.
    providers: BTreeMap<Node<'a>, BTreeSet<&'a str>>,
    bodies: BTreeMap<Node<'a>, Vec<(&'a str, &'a ProvidedMethod)>>,
}

// A public receiver alone does not make a private path to a trait
// usable. Include anonymous imports that enable method lookup.
fn named<'a>(links: &Links<'a>, seeds: &[Node<'a>]) -> BTreeSet<(&'a str, Node<'a>)> {
    let mut pending: Vec<_> = seeds.iter().map(|&node| (node.0, node)).collect();
    let mut names = BTreeSet::new();
    while let Some((root, node)) = pending.pop() {
        if names.insert((root, node))
            && let Some(edges) = links.get(&node)
        {
            for &(target, edge, _) in edges {
                if edge.is_export()
                    || edge
                        .usage
                        .as_ref()
                        .is_some_and(|d| d.trait_member.is_none())
                {
                    pending.push((root, target));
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
    traverse(refs, seeds, include_hidden, Factories::default())
}

fn traverse<'a>(
    refs: impl Iterator<Item = &'a Reference> + Clone,
    seeds: impl Iterator<Item = Node<'a>>,
    include_hidden: bool,
    mut factories: Factories<'a>,
) -> BTreeMap<Node<'a>, Route<'a>> {
    let mut links = Links::new();
    let seeds: Vec<_> = seeds.collect();
    let mut linked = BTreeMap::new();
    let mut defaults = BTreeMap::new();
    let mut inherited = BTreeMap::new();
    for r in refs
        .clone()
        .filter(|r| r.kind == "module" && !r.target.contains("::"))
    {
        if let Some(d) = &r.usage {
            let root = (r.target_unit.as_str(), r.target_index);
            linked.insert(root.0, &d.linked);
            for body in &d.provided_methods {
                let method = (body.method.0.as_str(), body.method.1);
                if let Some(providers) = factories.providers.get_mut(&method) {
                    providers.insert(root.0);
                    if let Some(((unit, index), _)) = &body.receiver {
                        factories
                            .bodies
                            .entry((unit, *index))
                            .or_default()
                            .push((root.0, body));
                    }
                }
            }
            for ((unit, index), ty) in &d.defaults {
                defaults
                    .entry((unit.as_str(), *index))
                    .or_insert_with(Vec::new)
                    .push((root.0, *ty));
            }
            for edge in &d.parents {
                let target = (edge.member.0.as_str(), edge.member.1);
                let child = (edge.child.0.as_str(), edge.child.1);
                inherited
                    .entry(target)
                    .or_insert_with(Vec::new)
                    .push((child, root.0, edge.proven));
            }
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
            let Some(parent) = d.exposed_by else { continue };
            if let Some(edges) = inherited.get(&target) {
                for &(child, _, _) in edges {
                    links.entry(child).or_default().push((target, r, None));
                }
            }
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

    let names = named(&links, &seeds);
    let mut exposed = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut pending: VecDeque<_> = seeds
        .into_iter()
        .map(|node| (node, None, Route::default(), node.0, Access::Named))
        .collect();
    while let Some((node, instance, route, root, access)) = pending.pop_front() {
        if !seen.insert((node, instance, root, access, route.uncertain)) {
            continue;
        }
        // A public trait declaration alone does not select its default body.
        if !factories.providers.contains_key(&node) {
            let best = exposed.entry(node).or_insert(route);
            if best.uncertain {
                *best = route;
            }
        }
        let Some(edges) = links.get(&node) else {
            continue;
        };
        for &(target, r, required) in edges {
            let loaded = |unit: &str| {
                unit == root
                    || linked
                        .get(root)
                        .is_some_and(|deps| deps.iter().any(|d| d == unit))
            };
            if r.usage.is_some() && target.0 != node.0 && !loaded(target.0) {
                continue;
            }
            // Only the constructor check needs these possible implementations.
            // They do not expose a receiver or its other members.
            if let Some(receiver @ (ReturnedReceiver::Opaque | ReturnedReceiver::Dyn)) =
                r.returned_receiver
                && let Some(methods) = factories.methods.get(&target)
            {
                for &(method, requires_sized_self) in methods {
                    if (receiver == ReturnedReceiver::Opaque || !requires_sized_self)
                        && match factories.providers.get(&method) {
                            Some(providers) => providers.iter().any(|unit| loaded(unit)),
                            None => loaded(method.0),
                        }
                    {
                        exposed.entry(method).or_insert(Route {
                            entry: None,
                            uncertain: true,
                        });
                    }
                }
            }
            let mut next_route = route;
            if let Some(d) = &r.usage
                && let Some((unit, index)) = &d.trait_member
                && linked.contains_key(unit.as_str())
                && !names.contains(&(root, (unit.as_str(), *index)))
            {
                // A reachable child is sufficient only in a crate that loaded
                // the implementation providing the supertrait obligation.
                let Some(proven) = inherited
                    .get(&target)
                    .into_iter()
                    .flatten()
                    .filter(|&&(child, provider, _)| child == node && loaded(provider))
                    .map(|&(_, _, proven)| proven)
                    .max()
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
            if let Some(index) = r.trait_default {
                if access == Access::Bound {
                    continue;
                }
                if let Some(impls) = defaults.get(&(node.0, index)) {
                    for &(provider, ty) in impls {
                        if loaded(provider) {
                            pending.push_back((target, ty, next_route, root, Access::Named));
                        }
                    }
                }
                if access == Access::Anonymous {
                    continue;
                }
            }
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
            // A single entry must supply both the receiver and the access trait.
            // An argument in a signature alone supplies neither.
            if let Some(bodies) = factories.bodies.get(&target) {
                let named = names.contains(&(root, target));
                let delivered = r.returned_receiver == Some(ReturnedReceiver::Concrete);
                if named || delivered || r.returned_receiver == Some(ReturnedReceiver::Contained) {
                    for &(provider, body) in bodies {
                        let tr = (body.access.0.as_str(), body.access.1);
                        let expected = body.receiver.as_ref().and_then(|r| r.1);
                        if !loaded(provider)
                            || !names.contains(&(root, tr))
                            || expected
                                .zip(r.api_instances.as_ref())
                                .is_some_and(|(expected, actual)| !actual.contains(&expected))
                        {
                            continue;
                        }
                        let method = (body.method.0.as_str(), body.method.1);
                        let entry = exposed.entry(method).or_insert(Route {
                            entry: None,
                            uncertain: true,
                        });
                        entry.uncertain &=
                            !body.proven || next_route.uncertain || !(named || delivered);
                    }
                }
            }
            if let Some(instances) = &r.api_instances {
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

// A returned trait object or opaque bound can provide a possible route
// without identifying the concrete implementation.
pub(super) fn constructors(refs: &[Reference]) -> BTreeMap<Node<'_>, Route<'_>> {
    let seeds = refs
        .iter()
        .filter(|r| r.kind == "module" && !r.target.contains("::"))
        .map(|r| (r.target_unit.as_str(), r.target_index));
    let mut factories = Factories::default();
    for r in refs {
        if let Some(f) = &r.impl_trait
            && let (Some(method), Some((unit, tr))) = (f.indirect_method, &f.receiver_trait)
        {
            let method = (r.unit.as_str(), method);
            if f.default_body {
                factories.providers.entry(method).or_default();
            }
            factories
                .methods
                .entry((unit.as_str(), *tr))
                .or_default()
                .insert((method, f.requires_sized_self));
        }
    }
    traverse(refs.iter(), seeds, true, factories)
}
