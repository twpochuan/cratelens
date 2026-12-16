use crate::judge::Reference;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Export {
    owners: BTreeSet<(String, u32)>,
    paths: BTreeSet<String>,
    upstream: BTreeSet<(String, String)>,
}

// rustc metadata identifies the individual re-export statement in the linked
// crate. Its defining unit supplies the resolved spelling used by that statement.
pub(crate) fn link_bindings(refs: &mut [Reference]) {
    let mut exports = BTreeMap::<String, Export>::new();
    for r in refs.iter() {
        for export in &r.exports {
            let binding = exports.entry(export.key.clone()).or_default();
            binding.owners.insert((r.unit.clone(), r.source_index));
            binding.paths.extend(export.paths.iter().cloned());
            binding.upstream.extend(export.upstream.iter().cloned());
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
                // Follow the binding rustc selected, never other aliases
                // of the same terminal definition. These edges affect usage only.
                if r.is_export()
                    || r.usage.is_some()
                    || (r.is_dependency() && !matches!(r.kind.as_str(), "import" | "reexport"))
                {
                    r.route.extend(export.owners.iter().cloned());
                }
                if !r.is_export() && r.usage.is_none() {
                    r.via
                        .extend(export.paths.iter().map(|path| format!("{path}{suffix}")));
                }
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
