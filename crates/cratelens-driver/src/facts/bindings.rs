use super::Collector;
use crate::compiler::{self, Reexport};
use crate::symbols::definition_path;
use rustc_hir::def::{DefKind, Namespace, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind, Node};
use rustc_span::{Symbol, kw};
use std::collections::HashSet;

impl<'tcx> Collector<'_, 'tcx> {
    fn import_chain(&mut self, scope: HirId, name: Symbol, target: DefId) -> Vec<LocalDefId> {
        let module = self.tcx.parent_module(scope).to_local_def_id();
        // Each block's item bindings apply throughout the block, including before the use.
        for (_, node) in self.tcx.hir_parent_iter(scope) {
            if matches!(node, Node::Item(item) if matches!(item.kind, ItemKind::Mod(..))) {
                break;
            }
            let Node::Block(block) = node else {
                continue;
            };
            let imports = self.block_imports.entry(block.hir_id).or_insert_with(|| {
                block
                    .stmts
                    .iter()
                    .filter_map(|stmt| match stmt.kind {
                        hir::StmtKind::Item(id) => Some(self.tcx.hir_item(id)),
                        _ => None,
                    })
                    .flat_map(compiler::imports)
                    .collect()
            });
            let mut globs = Vec::new();
            for &compiler::Import {
                path, def, alias, ..
            } in imports.iter()
            {
                if let Some(alias) = alias
                    && alias.name == name
                    && path
                        .res
                        .present_items()
                        .any(|r| r.opt_def_id() == Some(target))
                {
                    return vec![def];
                }
                if alias.is_none()
                    && let Some(origin) = path.res.present_items().find_map(|r| r.opt_def_id())
                {
                    let children = match origin.as_local() {
                        Some(local) => self.tcx.module_children_local(local),
                        None => self.tcx.module_children(origin),
                    };
                    if children.iter().any(|c| {
                        c.ident.name == name
                            && c.res.opt_def_id() == Some(target)
                            && c.vis.is_accessible_from(module, self.tcx)
                    }) {
                        globs.push(def);
                    }
                }
            }
            if globs.len() == 1 {
                return globs;
            }
            if globs.len() > 1 {
                // The definition is known, but the compiler table does not select a facade.
                self.unattributed += 1;
                return Vec::new();
            }
        }
        if self.indexed_modules.insert(module) {
            for binding in self.tcx.module_children_local(module) {
                if let Some(id) = binding.res.opt_def_id() {
                    for reexport in &binding.reexport_chain {
                        if let Some(import) = reexport.id().and_then(|item| item.as_local()) {
                            self.imports
                                .entry((module, binding.ident.name, id))
                                .or_default()
                                .push(import);
                        }
                    }
                }
            }
        }
        self.imports
            .get(&(module, name, target))
            .cloned()
            .unwrap_or_default()
    }

    fn binding_key(&self, id: DefId, namespace: Option<Namespace>) -> String {
        format!("{:?}/{namespace:?}", self.tcx.def_path_hash(id))
    }

    fn upstream_binding(
        &self,
        reexport: Reexport,
        name: Symbol,
        namespace: Option<Namespace>,
        tail: &str,
    ) -> Option<(String, String)> {
        let id = reexport.id()?;
        Some(if matches!(reexport, Reexport::Glob(_)) {
            (
                self.binding_key(id, Some(Namespace::TypeNS)),
                format!("::{name}{tail}"),
            )
        } else {
            (self.binding_key(id, namespace), tail.to_owned())
        })
    }

    fn provenance(
        &mut self,
        path: &hir::Path<'tcx>,
        prefix: &[&'tcx hir::PathSegment<'tcx>],
        id: HirId,
        seen: &mut HashSet<LocalDefId>,
        upstream: &mut Vec<(String, String)>,
    ) -> Vec<String> {
        let mut segments = prefix.to_vec();
        segments.extend(path.segments);
        if segments.len() > 1
            && segments
                .last()
                .is_some_and(|s| s.ident.name == kw::SelfLower)
        {
            segments.pop();
        }
        let absolute = segments
            .first()
            .is_some_and(|s| s.ident.name == kw::PathRoot);
        segments.retain(|s| s.ident.name != kw::PathRoot);
        let Some((first, rest)) = segments.split_first() else {
            return Vec::new();
        };
        let suffix = rest
            .iter()
            .map(|s| format!("::{}", s.ident.name))
            .collect::<String>();
        let mut via = Vec::new();
        // Each resolved intermediate prefix can preserve a facade (e.g. std) that
        // the terminal definition no longer names (e.g. core::mem::drop).
        for (index, segment) in segments.iter().enumerate() {
            if let Some(def) = segment.res.opt_def_id() {
                let mut name = definition_path(self.tcx, self.nominal(def));
                for child in &segments[index + 1..] {
                    name.push_str("::");
                    name.push_str(child.ident.name.as_str());
                }
                via.push(name);
            }
        }
        let first_def = first
            .res
            .opt_def_id()
            .or_else(|| rest.is_empty().then(|| path.res.opt_def_id()).flatten());
        let Some(first_def) = first_def else {
            return via;
        };
        let mut imports: Vec<_> = self
            .import_chain(id, first.ident.name, first_def)
            .into_iter()
            .map(|import| (import, first.ident.name, suffix.clone()))
            .collect();
        if imports.is_empty()
            && !absolute
            && let Some(binding) = self.prelude_bindings.get(&(first.ident.name, first_def))
            && !self
                .tcx
                .hir_parent_iter(id)
                .any(|(parent, _)| hir::find_attr!(self.tcx.hir_attrs(parent), NoImplicitPrelude))
        {
            via.push(format!("{binding}{suffix}"));
        }
        // Resolve the named child of each module prefix. The facade along a
        // qualified path may introduce an alias even when the caller imports nothing.
        let mut parent = Some(first_def);
        for (index, child) in rest.iter().enumerate() {
            let Some(module) = parent.filter(|def| self.tcx.def_kind(*def) == DefKind::Mod) else {
                break;
            };
            let bindings = match module.as_local() {
                Some(local) => self.tcx.module_children_local(local),
                None => self.tcx.module_children(module),
            };
            let expected = child.res.opt_def_id().or_else(|| {
                (index + 1 == rest.len())
                    .then(|| path.res.opt_def_id())
                    .flatten()
            });
            let binding = bindings.iter().find(|binding| {
                binding.ident.name == child.ident.name
                    && binding
                        .res
                        .opt_def_id()
                        .is_some_and(|def| expected.is_none_or(|expected| def == expected))
            });
            parent = binding.and_then(|b| b.res.opt_def_id()).or(expected);
            if let Some(binding) = binding {
                let tail = rest[index + 1..]
                    .iter()
                    .map(|s| format!("::{}", s.ident.name))
                    .collect::<String>();
                for import in &binding.reexport_chain {
                    if let Some(def) = import.id() {
                        if let Some(local) = def.as_local() {
                            imports.push((local, child.ident.name, tail.clone()));
                        } else if let Some(link) = self.upstream_binding(
                            *import,
                            child.ident.name,
                            binding.res.ns(),
                            &tail,
                        ) {
                            upstream.push(link);
                        }
                    }
                }
            }
        }
        while let Some((import, name, suffix)) = imports.pop() {
            if !seen.insert(import) {
                continue;
            }
            if let Some(compiler::Import {
                id,
                path: imported,
                prefix,
                alias,
                ..
            }) = compiler::imported(self.tcx, import, &mut self.import_leaves)
            {
                if alias.is_none() {
                    for module in imported
                        .res
                        .present_items()
                        .filter_map(|r| r.opt_def_id())
                        .filter(|def| self.tcx.def_kind(*def) == DefKind::Mod)
                    {
                        let children = match module.as_local() {
                            Some(local) => self.tcx.module_children_local(local),
                            None => self.tcx.module_children(module),
                        };
                        for binding in children.iter().filter(|b| b.ident.name == name) {
                            for reexport in &binding.reexport_chain {
                                if let Some(def) = reexport.id() {
                                    if let Some(local) = def.as_local() {
                                        imports.push((local, name, suffix.clone()));
                                    } else if let Some(link) = self.upstream_binding(
                                        *reexport,
                                        name,
                                        binding.res.ns(),
                                        &suffix,
                                    ) {
                                        upstream.push(link);
                                    }
                                }
                            }
                        }
                    }
                }
                let suffix = if alias.is_none() {
                    format!("::{name}{suffix}")
                } else {
                    suffix.clone()
                };
                for res in imported.res.present_items() {
                    let imported = hir::Path {
                        span: imported.span,
                        res,
                        segments: imported.segments,
                    };
                    let mut earlier = Vec::new();
                    via.extend(
                        self.provenance(&imported, &prefix, id, seen, &mut earlier)
                            .into_iter()
                            .map(|prefix| prefix + &suffix),
                    );
                    upstream.extend(earlier.into_iter().map(|(id, tail)| (id, tail + &suffix)));
                }
            }
        }
        via
    }

    pub(super) fn referred_path(
        &mut self,
        path: &hir::Path<'tcx>,
        id: HirId,
        import: Option<(&'static str, &compiler::Import<'tcx>)>,
    ) {
        let (category, target) = match path.res {
            Res::Def(category, target) => (category, target),
            Res::SelfTyAlias { alias_to, .. } | Res::SelfCtor(alias_to) => {
                let Some(adt) = self
                    .tcx
                    .type_of(alias_to)
                    .instantiate_identity()
                    .skip_norm_wip()
                    .ty_adt_def()
                else {
                    return;
                };
                (self.tcx.def_kind(adt.did()), adt.did())
            }
            _ => return,
        };
        if matches!(
            category,
            DefKind::TyParam | DefKind::LifetimeParam | DefKind::ConstParam
        ) {
            return;
        }
        let span = path.segments.last().map_or(path.span, |s| s.ident.span);
        // A generated segment can point into the macro definition, even for
        // local macros. The HIR node at the same byte range retains the call site.
        let span = if span.ctxt().is_root() {
            let node = self.tcx.hir_span_with_body(id);
            if node.source_equal(span) && !node.ctxt().is_root() {
                node
            } else {
                span
            }
        } else {
            span
        };
        let mut upstream = Vec::new();
        let prefix = import.map_or(&[][..], |(_, i)| i.prefix.as_slice());
        let via = self.provenance(path, prefix, id, &mut HashSet::new(), &mut upstream);
        let inferred_kind = match category {
            DefKind::Trait | DefKind::TraitAlias => "trait",
            DefKind::TyAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocTy => "type",
            _ => "value",
        };
        let binding = import.map(|(_, i)| self.binding_key(i.def.to_def_id(), path.res.ns()));
        let kind = import.map(|(kind, _)| kind);
        let prior = self.references.len();
        self.record_resolved(id, target, span, kind.unwrap_or(inferred_kind), via);
        if let Some(reference) = self.references.get_mut(prior) {
            upstream.sort();
            upstream.dedup();
            reference.upstream = upstream;
            reference.binding = binding;
        }
    }
}
