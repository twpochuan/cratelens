use super::{Collector, source_site};
use crate::symbols::definition_path;
use rustc_hir::def::DefKind;
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{self as hir, ExprKind, HirId, ItemKind, Node, PatKind, QPath};
use rustc_middle::hir::nested_filter;
use rustc_middle::ty;
use rustc_span::Span;

impl<'tcx> Visitor<'tcx> for Collector<'_, 'tcx> {
    type NestedFilter = nested_filter::All;
    fn maybe_tcx(&mut self) -> Self::MaybeTyCtxt {
        self.tcx
    }

    fn visit_id(&mut self, id: HirId) {
        if matches!(self.tcx.hir_node(id), Node::Synthetic) {
            return;
        }
        // A repeated nested invocation may share a span with another expansion.
        // Visit each expansion once regardless of how many HIR nodes it emitted.
        let span = self.tcx.hir_span_with_body(id);
        if span.from_expansion() && crate::compiler::conditional(self.tcx.hir_attrs(id)) {
            // Prefer the enclosing node when rustc reports the same start.
            let guard = self.guarded.entry(span.lo()).or_insert(span);
            if guard.hi() < span.hi() {
                *guard = span;
            }
        }
        let mut expansion = span.ctxt().outer_expn();
        if id.is_owner() && expansion == rustc_span::ExpnId::root() {
            expansion = self.tcx.expn_that_defined(id.owner);
        }
        while expansion != rustc_span::ExpnId::root() && !self.macros_seen.contains_key(&expansion)
        {
            let mut marker = None;
            let data = expansion.expn_data();
            if let Some(target) = data.macro_def_id {
                let index = self.references.len();
                self.record(id, target, data.call_site, "macro", Vec::new());
                if let rustc_span::ExpnKind::Macro(rustc_span::hygiene::MacroKind::Bang, path) =
                    data.kind
                    && !self.tcx.sess.source_map().is_imported(data.call_site)
                    && self.references.len() > index
                {
                    self.macro_route(id, path, target, data.call_site, index);
                    marker = Some(index);
                }
            }
            self.macros_seen.insert(expansion, marker);
            expansion = data.call_site.ctxt().outer_expn();
        }
    }

    fn visit_item(&mut self, item: &'tcx hir::Item<'tcx>) {
        let id = item.hir_id();
        let ident = item.kind.ident();
        if matches!(item.kind, ItemKind::Use(..)) {
            // A glob or group can have no identifier or expansion of its own.
            let site = ident.map_or(item.span, |i| i.span);
            self.marker(id, site, "definition");
            self.visit_id(id);
            for import in crate::compiler::imports(item) {
                self.import(import);
            }
            return;
        }
        if let Some(ident) = ident {
            self.marker(id, ident.span, "definition");
        }
        self.api_item(item);
        match item.kind {
            ItemKind::Mod(name, _) => self.marker(id, name.span, "module"),
            ItemKind::ForeignMod { .. } => self.marker(id, item.span, "ffi"),
            ItemKind::Fn { sig, .. } if sig.header.is_unsafe() => {
                self.marker(id, sig.span, "unsafe")
            }
            ItemKind::Trait { safety, .. } if safety.is_unsafe() => {
                self.marker(id, item.span, "unsafe")
            }
            ItemKind::Impl(implementation)
                if implementation
                    .of_trait
                    .is_some_and(|h| h.safety.is_unsafe()) =>
            {
                // The built-in Clone derive emits a hidden unsafe TrivialClone impl for copies.
                let def = item.owner_id.to_def_id();
                let derived_trivial_clone = self.tcx.is_builtin_derived(def)
                    && self.tcx.is_lang_item(
                        self.tcx.impl_trait_id(def),
                        crate::compiler::LangItem::TrivialClone,
                    );
                if !derived_trivial_clone {
                    self.marker(id, item.span, "unsafe")
                }
            }
            _ => {}
        }
        if let ItemKind::ExternCrate(_, name) = item.kind
            && let Some(krate) = self.tcx.extern_mod_stmt_cnum(item.owner_id.def_id)
        {
            self.record(id, krate.as_def_id(), name.span, "import", Vec::new());
            let def = item.owner_id.def_id;
            if name.name != rustc_span::kw::Underscore
                && let Some(kind) = crate::symbols::api_kind(self.tcx, def)
            {
                self.api_reexport(
                    id,
                    (definition_path(self.tcx, def.to_def_id()), name.span),
                    krate.as_def_id(),
                    kind,
                    std::iter::empty(),
                    Vec::new(),
                );
            }
        }
        intravisit::walk_item(self, item);
    }

    fn visit_path(&mut self, path: &hir::Path<'tcx>, id: HirId) {
        self.referred_path(path, id, None);
        intravisit::walk_path(self, path);
    }

    fn visit_generic_param(&mut self, p: &'tcx hir::GenericParam<'tcx>) {
        if let hir::GenericParamKind::Type {
            default: Some(ty), ..
        } = p.kind
            && p.span.from_expansion()
        {
            self.parameters.insert(ty.hir_id, Some(p.span));
        }
        intravisit::walk_generic_param(self, p);
    }

    fn visit_foreign_item(&mut self, item: &'tcx hir::ForeignItem<'tcx>) {
        self.marker(item.hir_id(), item.ident.span, "definition");
        self.api_foreign(item);
        intravisit::walk_foreign_item(self, item);
    }

    fn visit_field_def(&mut self, field: &'tcx hir::FieldDef<'tcx>) {
        self.member(field.hir_id, field.def_id, field.ident.span);
        self.api_field(field);
        intravisit::walk_field_def(self, field);
    }

    fn visit_variant(&mut self, variant: &'tcx hir::Variant<'tcx>) {
        self.member(variant.hir_id, variant.def_id, variant.ident.span);
        intravisit::walk_variant(self, variant);
    }

    fn visit_impl_item(&mut self, item: &'tcx hir::ImplItem<'tcx>) {
        self.marker(item.hir_id(), item.ident.span, "definition");
        self.api_impl_item(item);
        intravisit::walk_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'tcx hir::TraitItem<'tcx>) {
        self.marker(item.hir_id(), item.ident.span, "definition");
        self.api_trait_item(item);
        intravisit::walk_trait_item(self, item);
    }

    fn visit_block(&mut self, block: &'tcx hir::Block<'tcx>) {
        if block.rules == hir::BlockCheckMode::UnsafeBlock(hir::UnsafeSource::UserProvided) {
            self.marker(block.hir_id, block.span, "unsafe");
        }
        intravisit::walk_block(self, block);
    }

    fn visit_qpath(&mut self, path: &'tcx QPath<'tcx>, id: HirId, _: Span) {
        if let QPath::TypeRelative(_, segment) = path {
            if let Some(target) = self
                .types(id)
                .and_then(|types| types.type_dependent_def_id(id))
                .or_else(|| self.signature_projection(id))
            {
                let prior = self.references.len();
                self.record_resolved(id, target, segment.ident.span, "value", Vec::new());
                self.trait_route(id, target, prior);
            } else if source_site(segment.ident.span).is_some() {
                // Retain a coverage gap if neither resolution table identifies this projection.
                self.unattributed += 1;
            }
        }
        intravisit::walk_qpath(self, path, id);
    }

    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        let id = expr.hir_id;
        if let Some(types) = self.types(id) {
            match expr.kind {
                ExprKind::If(..) if expr.span.from_expansion() => self.branches.push(id),
                ExprKind::MethodCall(segment, ..) => {
                    if let Some(declared) = types.type_dependent_def_id(id) {
                        let prior = self.references.len();
                        let target = self.dispatch(id, declared, types.node_args(id));
                        self.record(
                            id,
                            target,
                            segment.ident.span,
                            "method",
                            vec![definition_path(self.tcx, declared)],
                        );
                        self.trait_route(id, declared, prior);
                    }
                }
                ExprKind::Call(callee, _) => {
                    if let ty::FnDef(def, _) = types.expr_ty(callee).kind() {
                        if self.tcx.is_foreign_item(*def) {
                            self.marker(id, callee.span, "ffi");
                        }
                        if matches!(self.tcx.def_kind(*def), DefKind::Ctor(..))
                            && let Some(adt) = types.expr_ty(expr).ty_adt_def()
                        {
                            self.record(
                                id,
                                adt.did(),
                                callee.span,
                                "construct",
                                vec![definition_path(self.tcx, self.nominal(*def))],
                            );
                        }
                    }
                }
                ExprKind::Path(ref path) => {
                    if let Some(def) = types.qpath_res(path, id).opt_def_id()
                        && matches!(self.tcx.def_kind(def), DefKind::Ctor(..) | DefKind::Variant)
                        && let Some(adt) = types.expr_ty(expr).ty_adt_def()
                    {
                        self.record(
                            id,
                            adt.did(),
                            expr.span,
                            "construct",
                            vec![definition_path(self.tcx, self.nominal(def))],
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
                        self.record(
                            id,
                            adt.did(),
                            path.span(),
                            "construct",
                            vec![definition_path(self.tcx, variant.def_id)],
                        );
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
