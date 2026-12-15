use super::{Collector, Export};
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
                    let children = compiler::children(self.tcx, origin);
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
                if let Some(id) = binding.res.opt_def_id()
                    && let Some(reexport) = compiler::direct(binding)
                    && let Some(import) = reexport.id().and_then(|item| item.as_local())
                {
                    self.imports
                        .entry((module, binding.ident.name, id))
                        .or_default()
                        .push(import);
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

    fn upstream_bindings(&self, child: &compiler::ModChild, tail: &str) -> Vec<(String, String)> {
        let mut links = Vec::new();
        let name = child.ident.name;
        let ns = child.res.ns();
        // Some rustc versions retain named links beyond the first crate.
        // Use those exact IDs even if an intermediate crate was not scanned.
        // A later glob needs an earlier spelling that a rename can erase.
        let mut same_name = true;
        for &link in &child.reexport_chain {
            match link {
                Reexport::Single(id) => {
                    links.push((self.binding_key(id, ns), tail.to_owned()));
                    same_name = false;
                }
                Reexport::Glob(id) if same_name => {
                    links.push((
                        self.binding_key(id, Some(Namespace::TypeNS)),
                        format!("::{name}{tail}"),
                    ));
                    links.push((
                        format!("{}/{name}", self.binding_key(id, ns)),
                        tail.to_owned(),
                    ));
                }
                _ => same_name = false,
            }
        }
        links
    }

    fn glob_members(&self, import: &compiler::Import<'tcx>, origin: DefId) -> Vec<Export> {
        if import.alias.is_some() || self.tcx.def_kind(origin) != DefKind::Mod {
            return vec![];
        }
        let id = import.def.to_def_id();
        let dest = self.tcx.parent_module(import.id).to_local_def_id();
        let exported: HashSet<_> = self
            .tcx
            .module_children_local(dest)
            .iter()
            .filter(|c| c.vis.is_public() && compiler::direct(c).and_then(|r| r.id()) == Some(id))
            .map(|c| (c.ident.name, c.res))
            .collect();
        let children = compiler::children(self.tcx, origin);
        let mut links = Vec::new();
        for child in children {
            let name = child.ident.name;
            if !exported.contains(&(name, child.res)) {
                continue;
            }
            let ns = child.res.ns();
            if !child.reexport_chain.is_empty() {
                links.push(Export {
                    key: format!("{}/{name}", self.binding_key(id, ns)),
                    paths: Vec::new(),
                    upstream: self.upstream_bindings(child, ""),
                });
            }
        }
        links.sort();
        links.dedup();
        links
    }

    fn follow(
        &self,
        binding: &compiler::ModChild,
        tail: &str,
        imports: &mut Vec<(LocalDefId, Symbol, DefId, String)>,
        upstream: &mut Vec<(String, String)>,
    ) {
        let Some(selected) = binding.res.opt_def_id() else {
            return;
        };
        let name = binding.ident.name;
        if let Some(link) = compiler::direct(binding) {
            if let Some(local) = link.id().and_then(|d| d.as_local()) {
                imports.push((local, name, selected, tail.to_owned()));
            } else {
                upstream.extend(self.upstream_bindings(binding, tail));
            }
        }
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
        let scope = compiler::path_scope(self.tcx, id, &mut segments);
        let root = compiler::path_root(self.tcx, id, &mut segments);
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
        let definitions = std::iter::once(root).chain(rest.iter().map(|s| s.res.opt_def_id()));
        for (index, def) in definitions.enumerate() {
            if let Some(def) = def {
                let mut name = definition_path(self.tcx, self.nominal(def));
                for child in &segments[index + 1..] {
                    name.push_str("::");
                    name.push_str(child.ident.name.as_str());
                }
                via.push(name);
            }
        }
        let first_def = if rest.is_empty() {
            path.res.opt_def_id().or(root)
        } else {
            root
        };
        let Some(first_def) = first_def else {
            return via;
        };
        let mut imports: Vec<_> = scope
            .into_iter()
            .flat_map(|scope| self.import_chain(scope, first.ident.name, first_def))
            .map(|import| (import, first.ident.name, first_def, suffix.clone()))
            .collect();
        if imports.is_empty()
            && scope == Some(id)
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
            let bindings = compiler::children(self.tcx, module);
            let expected = if index + 1 == rest.len() {
                path.res.opt_def_id().or_else(|| child.res.opt_def_id())
            } else {
                child.res.opt_def_id()
            };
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
                self.follow(binding, &tail, &mut imports, upstream);
            }
        }
        while let Some((import, name, selected, suffix)) = imports.pop() {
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
                // An unqualified name can denote the same module use as
                // self::name. Block bindings have no module path.
                if self.tcx.def_kind(self.tcx.parent(id.owner.to_def_id())) == DefKind::Mod {
                    let module = definition_path(self.tcx, self.tcx.parent_module(id).to_def_id());
                    via.push(format!("{module}::{name}{suffix}"));
                }
                if alias.is_none() {
                    for module in imported
                        .res
                        .present_items()
                        .filter_map(|r| r.opt_def_id())
                        .filter(|def| self.tcx.def_kind(*def) == DefKind::Mod)
                    {
                        let children = compiler::children(self.tcx, module);
                        // A glob may introduce both a type and a function with the
                        // same name. Follow the segment's exact definition before
                        // folding constructors into the nominal type.
                        for binding in children.iter().filter(|b| {
                            b.ident.name == name && b.res.opt_def_id() == Some(selected)
                        }) {
                            self.follow(binding, &suffix, &mut imports, upstream);
                        }
                    }
                }
                let suffix = if alias.is_none() {
                    format!("::{name}{suffix}")
                } else {
                    suffix.clone()
                };
                for res in imported.res.present_items() {
                    if alias.is_some() && res.opt_def_id() != Some(selected) {
                        continue;
                    }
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
        let inferred_kind = match category {
            DefKind::Trait | DefKind::TraitAlias => "trait",
            DefKind::TyAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocTy => "type",
            _ => "value",
        };
        let kind = import.map(|(kind, _)| kind);
        let leaf = import.map(|(_, leaf)| leaf);
        let prefix = leaf.map_or(&[][..], |i| i.prefix.as_slice());
        let public = leaf.filter(|i| self.tcx.visibility(i.def).is_public());
        let mut exports = public.map_or_else(Vec::new, |i| self.glob_members(i, target));
        // The type and its constructor count as one nominal import, but
        // they can reach the leaf through different globs. Store each
        // export's own route before combining paths on the import itself.
        let constructor = leaf.and_then(|i| i.path.res.value_ns).filter(|res| {
            path.res.ns() == Some(Namespace::TypeNS)
                && matches!(res, Res::Def(DefKind::Ctor(..), ctor) if self.tcx.parent(*ctor) == target)
        });
        let mut via = Vec::new();
        let mut upstream = Vec::new();
        for res in std::iter::once(path.res).chain(constructor) {
            let selected = hir::Path {
                span: path.span,
                res,
                segments: path.segments,
            };
            let mut links = Vec::new();
            let paths = self.provenance(&selected, prefix, id, &mut HashSet::new(), &mut links);
            if let Some(public) = public {
                let module = definition_path(self.tcx, self.tcx.parent_module(id).to_def_id());
                let alias = match public.alias {
                    Some(a) if a.name == kw::Underscore => None,
                    Some(a) => Some(format!("{module}::{}", a.name)),
                    None => Some(module), // The consumer appends the selected glob member.
                };
                exports.push(Export {
                    key: self.binding_key(public.def.to_def_id(), res.ns()),
                    paths: paths
                        .iter()
                        .cloned()
                        .chain(alias)
                        .chain([definition_path(self.tcx, self.nominal(target))])
                        .collect(),
                    upstream: links.clone(),
                });
            }
            if res == path.res {
                via = paths;
                upstream = links;
            } else {
                via.extend(paths);
                upstream.extend(links);
            }
        }
        let prior = self.references.len();
        self.record_resolved(id, target, span, kind.unwrap_or(inferred_kind), via);
        if let Some(reference) = self.references.get_mut(prior) {
            upstream.sort();
            upstream.dedup();
            reference.upstream = upstream;
            reference.import_leaf = leaf.map(|leaf| {
                // A shared terminal or alias alone cannot distinguish
                // repetitions that substitute different module prefixes.
                let inputs: Vec<_> = leaf
                    .inputs()
                    .filter(|s| !s.is_dummy())
                    .filter_map(|s| self.paths.location(self.tcx.sess.source_map(), s))
                    .collect();
                format!("{} {inputs:?}", leaf.label(path.res.ns()))
            });
            reference.exports = exports;
        }
    }
}
