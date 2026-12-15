use super::rules::{BoundaryPolicy, CycleRule, Scope};
use crate::judge::Reference;
use crate::report::{Finding, Hop, Location};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Node {
    name: String,
    unit: String,
}
type EdgeSite = (Location, String, String, String, (u64, usize));
type Edges = BTreeMap<Node, BTreeMap<Node, BTreeSet<EdgeSite>>>;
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
fn cyclic_sites<'a>(parts: &'a [BTreeSet<Node>], edges: &'a Edges) -> Ranks<'a> {
    let mut ranks = Ranks::new();
    for part in parts {
        for from in part {
            for (to, sites) in &edges[from] {
                if part.contains(to) {
                    ranks
                        .entry((&from.name, &to.name))
                        .or_default()
                        .extend(sites.iter().map(|site| (site, 0)));
                }
            }
        }
    }
    for sites in ranks.values_mut() {
        for (i, rank) in sites.values_mut().enumerate() {
            *rank = i + 1;
        }
    }
    ranks
}

fn hop(from: &Node, to: &Node, edges: &Edges, ranks: &Ranks<'_>) -> Hop {
    let values = &edges[from][to];
    let location = values.first().expect("nonempty edge").0.clone();
    Hop {
        source: from.name.clone(),
        target: to.name.clone(),
        count: values.len(),
        location,
        last_rank: ranks[&(from.name.as_str(), to.name.as_str())]
            [values.last().expect("nonempty edge")],
    }
}

pub(super) fn cycles(
    policy: &BoundaryPolicy,
    rule: &CycleRule,
    refs: &[Reference],
    out: &mut Vec<Finding>,
) {
    let units = refs
        .iter()
        .filter(|r| r.kind == "module")
        .map(|r| r.unit.as_str())
        .collect::<BTreeSet<_>>();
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
            name: a,
            unit: r.unit.clone(),
        };
        let to = Node {
            name: b,
            unit: r.target_unit.clone(),
        };
        if from == to {
            continue;
        }
        edges
            .entry(from.clone())
            .or_default()
            .entry(to.clone())
            .or_default()
            .insert((
                r.location(),
                r.kind.clone(),
                r.source.clone(),
                r.target.clone(),
                r.occurrence,
            ));
        forward.entry(to.clone()).or_default();
        forward.entry(from.clone()).or_default().insert(to.clone());
        reverse.entry(to).or_default().insert(from);
    }
    let parts = components(&forward, &reverse);
    let ranks = cyclic_sites(&parts, &edges);
    for component in &parts {
        let path = shortest(component, &forward);
        let hops: Vec<_> = path
            .windows(2)
            .map(|w| hop(&w[0], &w[1], &edges, &ranks))
            .collect();
        let mut internal = Vec::new();
        for a in component {
            for b in forward[a].intersection(component) {
                internal.push(hop(a, b, &edges, &ranks));
            }
        }
        out.push(Finding {
            rule: rule.id.clone(),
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
