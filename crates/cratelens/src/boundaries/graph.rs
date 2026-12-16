use super::rules::{BoundaryPolicy, CycleRule, Scope};
use crate::judge::{Conditional, Copies, Reference};
use crate::report::{Finding, Hop, Location, Paths};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Node {
    name: String,
    unit: String,
    path: String,
}
// Compiler-generated source and target names can be renumbered by
// unrelated conditional imports or impls. Count sites on the logical
// direction, preserving simultaneous references at the same position.
type EdgeSite = (Location, String, u64);
#[derive(Default)]
struct Occurrences {
    instances: BTreeSet<(String, String, usize)>,
    evidence: Vec<Rc<Conditional>>,
}
type Sites = BTreeMap<EdgeSite, Occurrences>;
type Edges = BTreeMap<Node, BTreeMap<Node, Sites>>;
type Links = BTreeMap<Node, BTreeSet<Node>>;

// Iterative Kosaraju avoids recursion through deep module graphs. Only cyclic
// components incur the per-source shortest-path search.
fn components(forward: &Links, reverse: &Links) -> Vec<BTreeSet<Node>> {
    let mut visited = BTreeSet::new();
    let mut finished = Vec::new();
    for first in forward.keys() {
        if visited.contains(first) {
            continue;
        }
        let mut stack = vec![(first, false)];
        while let Some((node, post)) = stack.pop() {
            if post {
                finished.push(node);
                continue;
            }
            if !visited.insert(node) {
                continue;
            }
            stack.push((node, true));
            stack.extend(forward[node].iter().rev().map(|n| (n, false)));
        }
    }
    let mut assigned = BTreeSet::new();
    let mut result = Vec::new();
    for first in finished.into_iter().rev() {
        if assigned.contains(first) {
            continue;
        }
        let mut stack = vec![first];
        let mut part = BTreeSet::new();
        while let Some(node) = stack.pop() {
            if !assigned.insert(node) {
                continue;
            }
            part.insert(node.clone());
            if let Some(children) = reverse.get(node) {
                stack.extend(children);
            }
        }
        if part.len() > 1 {
            result.push(part);
        }
    }
    result
}

fn shortest(component: &BTreeSet<Node>, forward: &Links) -> Vec<Node> {
    let mut best = Vec::new();
    for start in component {
        let mut queue = VecDeque::from([start]);
        let mut parent = BTreeMap::from([(start, None::<&Node>)]);
        while let Some(node) = queue.pop_front() {
            for next in &forward[node] {
                if !component.contains(next) {
                    continue;
                }
                if next == start {
                    let mut path = vec![node.clone()];
                    let mut current = node;
                    while let Some(previous) = parent[current] {
                        path.push(previous.clone());
                        current = previous;
                    }
                    path.reverse();
                    path.push(start.clone());
                    if best.is_empty() || (path.len(), &path) < (best.len(), &best) {
                        best = path;
                    }
                    queue.clear();
                    break;
                }
                if !parent.contains_key(next) {
                    parent.insert(next, Some(node));
                    queue.push_back(next);
                }
            }
        }
    }
    best
}

type Ranks<'a> = BTreeMap<(&'a str, &'a str), BTreeMap<&'a EdgeSite, usize>>;

// Compute cycles before dropping the unit identity. Otherwise two mutually
// exclusive directions could form a cycle. Number only the sites in cycles,
// once per logical edge and in source order regardless of Cargo message order.
fn cyclic_sites<'a>(
    parts: &'a [BTreeSet<Node>],
    edges: &'a Edges,
    gaps: &mut BTreeSet<String>,
) -> Ranks<'a> {
    let mut guards = BTreeMap::<_, Copies>::new();
    let mut ranks = Ranks::new();
    for part in parts {
        for from in part {
            for (to, sites) in &edges[from] {
                if part.contains(to) {
                    let union = ranks.entry((&from.name, &to.name)).or_default();
                    for (site, at_site) in sites {
                        let largest = union.entry(site).or_default();
                        *largest = (*largest).max(at_site.instances.len());
                        for copy in &at_site.evidence {
                            guards
                                .entry((&from.name, &to.name, site))
                                .or_default()
                                .observe(0, copy);
                        }
                    }
                }
            }
        }
    }
    gaps.extend(
        guards
            .into_iter()
            .filter_map(|((_, _, site), copies)| copies.gap(&site.0)),
    );
    for sites in ranks.values_mut() {
        let mut offset = 0;
        for rank in sites.values_mut() {
            let count = *rank;
            *rank = offset;
            offset += count;
        }
    }
    ranks
}

fn hop(from: &Node, to: &Node, edges: &Edges, ranks: Option<&Ranks<'_>>) -> Hop {
    let values = &edges[from][to];
    let (first, _) = values.first_key_value().expect("nonempty edge");
    let mut sites = Vec::new();
    if let Some(ranks) = ranks {
        let offsets = &ranks[&(from.name.as_str(), to.name.as_str())];
        for (site, at_site) in values {
            sites.push((offsets[site] + at_site.instances.len(), site.0.clone()));
        }
    }
    Hop {
        paths: Paths {
            source: from.path.clone(),
            target: to.path.clone(),
            ..Paths::default()
        },
        source: from.name.clone(),
        target: to.name.clone(),
        count: values.values().map(|v| v.instances.len()).sum(),
        location: first.0.clone(),
        sites,
    }
}

pub(super) fn cycles(
    policy: &BoundaryPolicy,
    rule: &CycleRule,
    refs: &[Reference],
    out: &mut Vec<Finding>,
    gaps: &mut BTreeSet<String>,
) {
    let mut units = BTreeSet::new();
    let mut modules = BTreeMap::new();
    for r in refs.iter().filter(|r| r.kind == "module") {
        units.insert(r.unit.as_str());
        let key = (r.unit.as_str(), r.target.as_str());
        let known = !r.target_key.unproven();
        modules.insert(key, known && !modules.contains_key(&key));
    }
    let endpoint = |unit: &str, path: &str, mut name: String| {
        if rule.scope == Scope::Module && modules.get(&(unit, path)) != Some(&true) {
            name.insert_str(0, "unproven:");
        }
        name
    };
    let mut edges = Edges::new();
    let mut forward = Links::new();
    let mut reverse = Links::new();
    for r in refs.iter().filter(|r| r.is_dependency()) {
        if !units.contains(r.target_unit.as_str())
            || (rule.scope == Scope::Module && r.unit != r.target_unit)
        {
            continue;
        }
        let (Some(a), Some(b)) = (
            policy.endpoint(rule.scope, &r.source_module),
            policy.endpoint(rule.scope, &r.target_module),
        ) else {
            continue;
        };
        let from = Node {
            name: endpoint(&r.unit, &a, r.owner_path(&a)),
            path: a,
            unit: r.unit.clone(),
        };
        let to = Node {
            name: endpoint(&r.target_unit, &b, r.destination(&b)),
            path: b,
            unit: r.target_unit.clone(),
        };
        if from == to {
            continue;
        }
        let at_site = edges
            .entry(from.clone())
            .or_default()
            .entry(to.clone())
            .or_default()
            .entry((r.location(), r.kind.clone(), r.occurrence.0))
            .or_default();
        at_site
            .instances
            .insert((r.source.clone(), r.target.clone(), r.occurrence.1));
        at_site.evidence.extend(r.count_evidence.iter().cloned());
        forward.entry(to.clone()).or_default();
        forward.entry(from.clone()).or_default().insert(to.clone());
        reverse.entry(to).or_default().insert(from);
    }
    let parts = components(&forward, &reverse);
    let ranks = cyclic_sites(&parts, &edges, gaps);
    for component in &parts {
        let path = shortest(component, &forward);
        let hops: Vec<_> = path
            .windows(2)
            .map(|w| hop(&w[0], &w[1], &edges, None))
            .collect();
        let mut internal = Vec::new();
        for a in component {
            for b in forward[a].intersection(component) {
                internal.push(hop(a, b, &edges, Some(&ranks)));
            }
        }
        out.push(Finding {
            rule: rule.id.clone(),
            paths: Some(Paths {
                source: path[0].path.clone(),
                target: path
                    .iter()
                    .map(|n| n.path.as_str())
                    .collect::<Vec<_>>()
                    .join(" -> "),
                ..Paths::default()
            }),
            source: path[0].name.clone(),
            target: path
                .iter()
                .map(|n| n.name.as_str())
                .collect::<Vec<_>>()
                .join(" -> "),
            kind: "cycle".into(),
            origin: if rule.scope == Scope::Owner {
                "owner".into()
            } else {
                "module".into()
            },
            reason: rule.reason.clone(),
            location: Some(hops[0].location.clone()),
            hops,
            edges: internal,
            ..Finding::default()
        });
    }
}
