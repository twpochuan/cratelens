//! Follow the compiler's selected binding through local and workspace imports.
use super::bindings::Routes;
use super::{Collector, Export};
use crate::compiler;
use crate::symbols::definition_path;
use rustc_hir::def::{DefKind, Namespace, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, ExprKind, HirId, Node};
use rustc_span::{Span, Symbol, kw};
use std::collections::HashSet;

impl<'tcx> Collector<'_, 'tcx> {
    pub(super) fn record_resolved(
        &mut self,
        id: HirId,
        mut target: DefId,
        span: Span,
        mut kind: &'static str,
        mut via: Vec<String>,
    ) {
        if let Node::Expr(expr) = self.tcx.hir_node(id)
            && let Node::Expr(parent) = self.tcx.parent_hir_node(id)
            && let ExprKind::Call(callee, _) = parent.kind
            && callee.hir_id == id
            && let Some(types) = self.types(id)
            && let Some((declared, args)) = crate::compiler::function(types.expr_ty(expr))
        {
            kind = "call";
            via.push(definition_path(self.tcx, self.nominal(target)));
            via.push(definition_path(self.tcx, self.nominal(declared)));
            target = args.map_or(declared, |args| self.dispatch(id, declared, args));
        }
        self.record(id, target, span, kind, via);
    }

    // Trait lookup records the import ID, but a glob can introduce an
    // alias. Follow its name only when the selected trait identifies it.
    fn trait_name(&mut self, import: LocalDefId, owner: DefId) -> Symbol {
        let tcx = self.tcx;
        if let Some(names) = tcx.resolutions(()).glob_map.get(&import)
            && let Some(leaf) = compiler::imported(tcx, import, &mut self.import_leaves)
            && let Some(module) = leaf.path.res.type_ns.and_then(|r| r.opt_def_id())
            && tcx.def_kind(module) == DefKind::Mod
        {
            let scope = tcx.parent_module(leaf.id).to_def_id();
            let mut aliases = compiler::children(tcx, module).iter().filter(|c| {
                c.res.opt_def_id() == Some(owner)
                    && names.contains(&c.ident.name)
                    && c.vis.is_accessible_from(scope, tcx)
            });
            if let Some(alias) = aliases.next()
                && aliases.next().is_none()
            {
                return alias.ident.name;
            }
        }
        tcx.item_name(owner)
    }

    // Only an actual public binding in this module supplies a policy path.
    fn trait_export(&self, import: LocalDefId, owner: DefId) -> Option<String> {
        let tcx = self.tcx;
        let leaf = self.import_leaves.get(&import)?;
        if !tcx.visibility(import).is_public()
            || tcx.def_kind(tcx.parent(leaf.id.owner.to_def_id())) != DefKind::Mod
        {
            return None;
        }
        let module = tcx.parent_module(leaf.id).to_local_def_id();
        let name = if let Some(alias) = leaf.alias {
            if leaf.path.res.type_ns?.opt_def_id()? != owner {
                return None;
            }
            alias.name
        } else {
            let used = tcx.resolutions(()).glob_map.get(&import)?;
            let mut exports = tcx.module_children_local(module).iter().filter(|c| {
                c.vis.is_public()
                    && c.res.opt_def_id() == Some(owner)
                    && compiler::direct(c).and_then(|link| link.id()) == Some(import.to_def_id())
                    && used.contains(&c.ident.name)
            });
            let first = exports.next()?;
            if exports.next().is_some() {
                return None;
            }
            first.ident.name
        };
        (name != kw::Underscore)
            .then(|| format!("{}::{name}", definition_path(tcx, module.to_def_id())))
    }

    // Method syntax has no written trait path. rustc retains the
    // transitive import IDs for each candidate at this expression.
    pub(super) fn trait_route(&mut self, id: HirId, declared: DefId, prior: usize) {
        if let Some(owner) = self.tcx.trait_of_assoc(declared)
            && let Some(traits) = self.tcx.in_scope_traits(id)
            && let Some(selected) = traits.iter().find(|t| t.def_id == owner)
            && let Some(types) = self.types(id)
            && self.references.len() > prior
        {
            let imports = selected
                .import_ids
                .iter()
                .copied()
                .filter(|i| types.used_trait_imports.contains(i))
                .map(|i| {
                    (
                        i,
                        self.trait_name(i, owner),
                        owner,
                        format!("::{}", self.tcx.item_name(declared)),
                    )
                })
                .collect();
            let mut used = HashSet::new();
            let mut upstream = Vec::new();
            self.trace_imports(
                imports,
                &mut used,
                &mut upstream,
                &mut Vec::new(),
                Routes::AllPaths,
            );
            for &import in &used {
                if let Some(path) = self.trait_export(import, owner) {
                    let method = self.tcx.item_name(declared);
                    self.references[prior].via.push(format!("{path}::{method}"));
                }
            }
            let hit = &mut self.references[prior];
            hit.via.sort();
            hit.via.dedup();
            hit.import_route(self.tcx, used.into_iter());
            hit.upstream = upstream;
        }
    }

    fn path_target(
        &self,
        path: &hir::Path<'tcx>,
        id: HirId,
    ) -> Option<(DefId, Span, &'static str)> {
        let (category, target) = match path.res {
            Res::Def(category, target) => (category, target),
            Res::SelfTyAlias { alias_to, .. } | Res::SelfCtor(alias_to) => {
                let adt = self
                    .tcx
                    .type_of(alias_to)
                    .instantiate_identity()
                    .skip_norm_wip()
                    .ty_adt_def()?;
                (self.tcx.def_kind(adt.did()), adt.did())
            }
            _ => return None,
        };
        if matches!(
            category,
            DefKind::TyParam | DefKind::LifetimeParam | DefKind::ConstParam
        ) {
            return None;
        }
        let mut span = path.segments.last().map_or(path.span, |s| s.ident.span);
        // A generated segment can point into the macro definition, even for
        // local macros. The HIR node at the same byte range retains the call site.
        if span.ctxt().is_root() {
            let node = self.tcx.hir_span_with_body(id);
            if node.source_equal(span) && !node.ctxt().is_root() {
                span = node;
            }
        }
        let inferred_kind = match category {
            DefKind::Trait | DefKind::TraitAlias => "trait",
            DefKind::TyAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocTy => "type",
            _ => "value",
        };
        Some((target, span, inferred_kind))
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

    pub(super) fn referred_path(
        &mut self,
        path: &hir::Path<'tcx>,
        id: HirId,
        import: Option<(&'static str, &compiler::Import<'tcx>)>,
    ) {
        let Some((target, span, inferred_kind)) = self.path_target(path, id) else {
            return;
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
        let mut used = HashSet::new();
        for res in std::iter::once(path.res).chain(constructor) {
            let selected = hir::Path {
                span: path.span,
                res,
                segments: path.segments,
            };
            let mut links = Vec::new();
            let mut route = HashSet::new();
            let paths = self.provenance(
                &selected,
                prefix,
                id,
                &mut route,
                &mut links,
                Routes::AllPaths,
            );
            if let Some(public) = public {
                self.api_import(public, res.opt_def_id().unwrap_or(target), &route, &links);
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
            if leaf.is_none() {
                used = route;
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
            reference.import_route(self.tcx, used.into_iter());
            if let Some(leaf) = leaf {
                let label = leaf.label(path.res.ns());
                reference.source_key = reference.source_key.imported(&reference.source, &label);
                let inputs: Vec<_> = leaf
                    .inputs()
                    .filter(|s| !s.is_dummy())
                    .filter_map(|s| self.paths.location(self.tcx.sess.source_map(), s))
                    .collect();
                reference.import_leaf = Some(format!("{label} {inputs:?}"));
            }
            reference.exports = exports;
        }
    }

    pub(super) fn extern_crate(&mut self, id: HirId, name: rustc_span::Ident, target: DefId) {
        let index = self.references.len();
        self.record(id, target, name.span, "import", Vec::new());
        let def = id.owner.def_id;
        if name.name == kw::Underscore {
            return;
        }
        let path = definition_path(self.tcx, def.to_def_id());
        // Downstream metadata identifies the binding by this declaration.
        if self.tcx.visibility(def).is_public()
            && self.tcx.def_kind(self.tcx.parent(def.to_def_id())) == DefKind::Mod
        {
            let key = self.binding_key(def.to_def_id(), Some(Namespace::TypeNS));
            if let Some(hit) = self.references.get_mut(index) {
                hit.exports.push(Export {
                    key,
                    paths: vec![path.clone()],
                    upstream: Vec::new(),
                });
            }
        }
        if let Some(kind) = crate::symbols::api_kind(self.tcx, def) {
            self.api_reexport(
                id,
                (path, name.span),
                target,
                kind,
                std::iter::empty(),
                Vec::new(),
            );
        }
    }

    pub(super) fn import(&mut self, import: crate::compiler::Import<'tcx>) {
        let crate::compiler::Import { id, def, path, .. } = import;
        let kind = if self.tcx.visibility(def).is_public() {
            "reexport"
        } else {
            "import"
        };
        let mut seen = HashSet::new();
        // A type and its constructor share one nominal import. Keep the
        // type canonical regardless of rustc's namespace iteration order.
        let resolutions = [path.res.type_ns, path.res.value_ns, path.res.macro_ns];
        for res in resolutions.into_iter().flatten() {
            if let Some(target) = res.opt_def_id()
                && seen.insert(self.nominal(target))
            {
                self.referred_path(
                    &hir::Path {
                        span: path.span,
                        res,
                        segments: path.segments,
                    },
                    id,
                    Some((kind, &import)),
                );
            }
        }
    }
}
