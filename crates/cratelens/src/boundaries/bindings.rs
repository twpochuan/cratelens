use crate::judge::Reference;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Export {
    paths: BTreeSet<String>,
    upstream: BTreeSet<(String, String)>,
}

// rustc metadata identifies the individual re-export statement in the linked
// crate. Its defining unit supplies the resolved spelling used by that statement.
pub(crate) fn link_bindings(refs: &mut [Reference]) {
    let mut exports = BTreeMap::<String, Export>::new();
    for r in refs.iter() {
        for (member, to, tail) in &r.binding_links {
            exports
                .entry(member.clone())
                .or_default()
                .upstream
                .insert((to.clone(), tail.clone()));
        }
        if let Some(id) = &r.binding {
            let binding = exports.entry(id.clone()).or_default();
            binding.paths.insert(r.target.clone());
            binding.paths.extend(r.via.iter().cloned());
            binding.upstream.extend(r.upstream.iter().cloned());
        }
    }
    for r in refs {
        for first in &r.upstream {
            let mut queue = vec![first.clone()];
            let mut seen = BTreeSet::new();
            while let Some((id, suffix)) = queue.pop() {
                let Some(export) = exports.get(&id) else {
                    continue;
                };
                if !seen.insert(id) {
                    continue;
                }
                r.via
                    .extend(export.paths.iter().map(|path| format!("{path}{suffix}")));
                queue.extend(
                    export
                        .upstream
                        .iter()
                        .map(|(key, tail)| (key.clone(), format!("{tail}{suffix}"))),
                );
            }
        }
        r.via.retain(|path| path != &r.target);
        r.via.sort();
        r.via.dedup();
    }
}
