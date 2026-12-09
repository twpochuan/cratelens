use crate::definition_path;
use crate::paths::WorkspacePaths;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{self as hir, ExprKind, HirId, ItemKind, Node, PatKind, QPath, UseKind};
use rustc_middle::hir::nested_filter;
use rustc_middle::ty::{self, TyCtxt, TypeckResults};
use rustc_span::hygiene::ExpnKind;
use rustc_span::{FileName, Span, Symbol, kw};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

fn source_site(span: Span) -> Option<Span> {
    if span.is_dummy()
        || (!span.ctxt().is_root()
            && matches!(span.ctxt().outer_expn_data().kind, ExpnKind::AstPass(..)))
    {
        return None;
    }
    let site = span.source_callsite();
    (!site.is_dummy()).then_some(site)
}

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Reference {
    file: String,
    line: usize,
    column: usize,
    source: String,
    source_module: String,
    target: String,
    via: Vec<String>,
    kind: &'static str,
}

pub(crate) struct Collector<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    paths: &'a mut WorkspacePaths,
    macros_seen: HashSet<(DefId, Span)>,
    indexed_modules: HashSet<LocalDefId>,
    block_imports: HashMap<HirId, Vec<hir::ItemId>>,
    imports: HashMap<(LocalDefId, Symbol, DefId), Vec<LocalDefId>>,
    pub(crate) references: Vec<Reference>,
    pub(crate) unattributed: usize,
}

impl<'a, 'tcx> Collector<'a, 'tcx> {
    pub(crate) fn new(tcx: TyCtxt<'tcx>, paths: &'a mut WorkspacePaths) -> Self {
        Self {
            tcx,
            paths,
            references: Vec::new(),
            macros_seen: HashSet::new(),
            indexed_modules: HashSet::new(),
            block_imports: HashMap::new(),
            imports: HashMap::new(),
            unattributed: 0,
        }
    }

    fn types(&self, id: HirId) -> Option<&'tcx TypeckResults<'tcx>> {
        self.tcx
            .has_typeck_results(id.owner.def_id)
            .then(|| self.tcx.typeck(id.owner.def_id))
            .filter(|types| types.hir_owner == id.owner)
    }

    fn nominal(&self, id: DefId) -> DefId {
        if matches!(self.tcx.def_kind(id), DefKind::Ctor(..)) {
            self.tcx.parent(id)
        } else {
            id
        }
    }

    fn source_owner(&self, id: HirId) -> DefId {
        if matches!(self.tcx.hir_node(id), Node::Item(item) if matches!(item.kind, ItemKind::Use(..)))
        {
            for (parent, node) in self.tcx.hir_parent_iter(id) {
                match node {
                    Node::Block(_) => return parent.owner.to_def_id(),
                    Node::Item(_) | Node::Crate(_) => break,
                    _ => {}
                }
            }
        }
        id.owner.to_def_id()
    }

    fn record(
        &mut self,
        id: HirId,
        target: DefId,
        span: Span,
        kind: &'static str,
        mut via: Vec<String>,
    ) {
        let Some(span) = source_site(span) else {
            return;
        };
        let loc = self.tcx.sess.source_map().lookup_char_pos(span.lo());
        let file = match &loc.file.name {
            FileName::Real(name) => name.local_path().and_then(|p| self.paths.relative(p)),
            _ => None,
        };
        let Some(file) = file else {
            self.unattributed += 1;
            return;
        };
        let target = self.nominal(target);
        if self.tcx.def_kind(target) == DefKind::TyAlias
            && let Some(adt) = self
                .tcx
                .type_of(target)
                .instantiate_identity()
                .skip_norm_wip()
                .ty_adt_def()
        {
            via.push(definition_path(self.tcx, adt.did()));
        }
        if let Some(implementation) = self.tcx.impl_of_assoc(target)
            && let Some(adt) = self
                .tcx
                .type_of(implementation)
                .instantiate_identity()
                .skip_norm_wip()
                .ty_adt_def()
        {
            via.push(format!(
                "{}::{}",
                definition_path(self.tcx, adt.did()),
                self.tcx.item_name(target)
            ));
        }
        let target = definition_path(self.tcx, target);
        via.retain(|path| path != &target);
        via.sort();
        via.dedup();
        self.references.push(Reference {
            source: definition_path(self.tcx, self.source_owner(id)),
            source_module: definition_path(self.tcx, self.tcx.parent_module(id).to_def_id()),
            target,
            via,
            kind,
            file,
            line: loc.line,
            column: loc.col.0 + 1,
        });
    }

    fn macros(&mut self, id: HirId, span: Span) {
        for expansion in span.macro_backtrace() {
            if let Some(target) = expansion.macro_def_id
                && self.macros_seen.insert((target, expansion.call_site))
            {
                self.record(id, target, expansion.call_site, "macro", Vec::new());
            }
        }
    }

    pub(crate) fn macro_call_sites(&self) -> impl Iterator<Item = Span> + '_ {
        self.macros_seen.iter().map(|(_, site)| *site)
    }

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
                        hir::StmtKind::Item(id)
                            if matches!(self.tcx.hir_item(id).kind, ItemKind::Use(..)) =>
                        {
                            Some(id)
                        }
                        _ => None,
                    })
                    .collect()
            });
            let mut globs = Vec::new();
            for &id in imports.iter() {
                let item = self.tcx.hir_item(id);
                let ItemKind::Use(path, kind) = item.kind else {
                    continue;
                };
                if let UseKind::Single(alias) = kind
                    && alias.name == name
                    && path
                        .res
                        .present_items()
                        .any(|r| r.opt_def_id() == Some(target))
                {
                    return vec![item.owner_id.def_id];
                }
                if kind == UseKind::Glob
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
                        globs.push(item.owner_id.def_id);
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

    fn provenance(
        &mut self,
        path: &hir::Path<'tcx>,
        id: HirId,
        seen: &mut HashSet<LocalDefId>,
    ) -> Vec<String> {
        let segments: Vec<_> = path
            .segments
            .iter()
            .filter(|s| s.ident.name != kw::PathRoot)
            .collect();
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
        for import in self.import_chain(id, first.ident.name, first_def) {
            if !seen.insert(import) {
                continue;
            }
            if let Node::Item(item) = self.tcx.hir_node_by_def_id(import)
                && let ItemKind::Use(imported, kind @ (UseKind::Single(_) | UseKind::Glob)) =
                    item.kind
            {
                let suffix = if kind == UseKind::Glob {
                    format!("::{}{}", first.ident.name, suffix)
                } else {
                    suffix.clone()
                };
                for res in imported.res.present_items() {
                    let imported = hir::Path {
                        span: imported.span,
                        res,
                        segments: imported.segments,
                    };
                    via.extend(
                        self.provenance(&imported, item.hir_id(), seen)
                            .into_iter()
                            .map(|prefix| prefix + &suffix),
                    );
                }
            }
        }
        via
    }

    fn referred_path(&mut self, path: &hir::Path<'tcx>, id: HirId, kind: Option<&'static str>) {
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
        let via = self.provenance(path, id, &mut HashSet::new());
        let inferred_kind = match category {
            DefKind::Trait | DefKind::TraitAlias => "trait",
            DefKind::TyAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocTy => "type",
            _ => "value",
        };
        self.record_resolved(id, target, span, kind.unwrap_or(inferred_kind), via);
    }

    fn record_resolved(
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
            && let ty::FnDef(declared, args) = *types.expr_ty(expr).kind()
        {
            kind = "call";
            via.push(definition_path(self.tcx, self.nominal(target)));
            via.push(definition_path(self.tcx, self.nominal(declared)));
            target = self.dispatch(id, declared, args);
        }
        self.record(id, target, span, kind, via);
    }

    fn dispatch(&self, id: HirId, declared: DefId, args: ty::GenericArgsRef<'tcx>) -> DefId {
        if self.tcx.trait_of_assoc(declared).is_some()
            && let Ok(Some(instance)) = ty::Instance::try_resolve(
                self.tcx,
                ty::TypingEnv::post_analysis(self.tcx, id.owner.def_id),
                declared,
                args,
            )
            && let ty::InstanceKind::Item(target) = instance.def
        {
            return target;
        }
        declared
    }
}

impl<'tcx> Visitor<'tcx> for Collector<'_, 'tcx> {
    type NestedFilter = nested_filter::All;
    fn maybe_tcx(&mut self) -> Self::MaybeTyCtxt {
        self.tcx
    }

    fn visit_id(&mut self, id: HirId) {
        if !matches!(self.tcx.hir_node(id), Node::Synthetic) {
            let span = self.tcx.hir_span_with_body(id);
            if !span.ctxt().is_root() {
                self.macros(id, span);
            }
        }
    }

    fn visit_item(&mut self, item: &'tcx hir::Item<'tcx>) {
        if let Some(ident) = item.kind.ident() {
            self.record(
                item.hir_id(),
                item.owner_id.to_def_id(),
                ident.span,
                "definition",
                Vec::new(),
            );
        }
        if let ItemKind::ExternCrate(_, name) = item.kind
            && let Some(krate) = self.tcx.extern_mod_stmt_cnum(item.owner_id.def_id)
        {
            self.record(
                item.hir_id(),
                krate.as_def_id(),
                name.span,
                "import",
                Vec::new(),
            );
        }
        intravisit::walk_item(self, item);
    }

    fn visit_path(&mut self, path: &hir::Path<'tcx>, id: HirId) {
        self.referred_path(path, id, None);
        intravisit::walk_path(self, path);
    }

    fn visit_use(&mut self, path: &'tcx hir::UsePath<'tcx>, id: HirId) {
        if let Node::Item(item) = self.tcx.hir_node(id)
            && matches!(item.kind, ItemKind::Use(_, UseKind::ListStem))
        {
            return;
        }
        let kind = if self.tcx.visibility(id.owner).is_public() {
            "reexport"
        } else {
            "import"
        };
        let mut seen = HashSet::new();
        for res in path.res.present_items() {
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
                    Some(kind),
                );
            }
        }
    }

    fn visit_qpath(&mut self, path: &'tcx QPath<'tcx>, id: HirId, _: Span) {
        if let QPath::TypeRelative(_, segment) = path {
            if let Some(target) = self
                .types(id)
                .and_then(|types| types.type_dependent_def_id(id))
            {
                self.record_resolved(id, target, segment.ident.span, "value", Vec::new());
            } else if source_site(segment.ident.span).is_some() {
                // Certain item-signature projections have no body type-checking table.
                self.unattributed += 1;
            }
        }
        intravisit::walk_qpath(self, path, id);
    }

    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        let id = expr.hir_id;
        if let Some(types) = self.types(id) {
            match expr.kind {
                ExprKind::MethodCall(segment, ..) => {
                    if let Some(declared) = types.type_dependent_def_id(id) {
                        let target = self.dispatch(id, declared, types.node_args(id));
                        self.record(
                            id,
                            target,
                            segment.ident.span,
                            "method",
                            vec![definition_path(self.tcx, declared)],
                        );
                    }
                }
                ExprKind::Field(base, name) => {
                    if let Some(adt) = types.expr_ty_adjusted(base).ty_adt_def()
                        && !adt.is_enum()
                        && let Some(index) = types.opt_field_index(id)
                    {
                        self.record(
                            id,
                            adt.non_enum_variant().fields[index].did,
                            name.span,
                            "field",
                            Vec::new(),
                        );
                    }
                }
                ExprKind::Struct(path, fields, _) => {
                    if let Some(adt) = types.expr_ty(expr).ty_adt_def() {
                        let variant = adt.variant_of_res(types.qpath_res(path, id));
                        for field in fields {
                            if let Some(index) = types.opt_field_index(field.hir_id) {
                                self.record(
                                    id,
                                    variant.fields[index].did,
                                    field.ident.span,
                                    "field",
                                    Vec::new(),
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        intravisit::walk_expr(self, expr);
    }

    fn visit_pat(&mut self, pat: &'tcx hir::Pat<'tcx>) {
        let id = pat.hir_id;
        if let PatKind::Struct(ref path, fields, _) = pat.kind
            && let Some(types) = self.types(id)
            && let Some(adt) = types.pat_ty(pat).ty_adt_def()
        {
            let variant = adt.variant_of_res(types.qpath_res(path, id));
            for field in fields {
                if let Some(index) = types.opt_field_index(field.hir_id) {
                    self.record(
                        id,
                        variant.fields[index].did,
                        field.ident.span,
                        "field",
                        Vec::new(),
                    );
                }
            }
        }
        intravisit::walk_pat(self, pat);
    }
}
