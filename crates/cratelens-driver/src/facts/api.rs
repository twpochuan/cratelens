use super::Collector;
use crate::symbols::{api_kind, definition_path};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::Span;
use std::collections::HashSet;

fn bound_types<'tcx>(
    tcx: TyCtxt<'tcx>,
    clause: ty::Clause<'tcx>,
    pending: &mut Vec<Ty<'tcx>>,
    parent_recorded: impl Fn(ty::GenericArgsRef<'tcx>) -> bool,
) -> Option<DefId> {
    match clause.kind().skip_binder() {
        ty::ClauseKind::Trait(p) => {
            let tr = p.trait_ref;
            pending.extend(tr.args.types().skip(1));
            // rustc includes implicit size constraints even in explicit clauses.
            let lang = tcx.lang_items();
            let implicit = [
                lang.sized_trait(),
                lang.meta_sized_trait(),
                lang.pointee_sized_trait(),
            ];
            (!implicit.contains(&Some(tr.def_id))).then_some(tr.def_id)
        }
        ty::ClauseKind::Projection(p) => {
            // A caller can use both Pick<Input> and its result in a GAT equality.
            // A supertrait can supply inputs absent from the named bound.
            let (parent, own) = p.projection_term.trait_ref_and_own_args(tcx);
            if !parent_recorded(parent.args) {
                pending.extend(parent.args.types().skip(1));
            }
            pending.extend(own.iter().filter_map(|a| a.as_type()));
            pending.extend(p.term.as_type());
            None
        }
        _ => None,
    }
}

// Follow the bounds visible to a caller of an async or impl Trait
// function. The hidden concrete type and the body are not public API.
fn signature_types<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> HashSet<DefId> {
    let mut pending = vec![ty];
    let mut symbols = HashSet::new();
    let mut opaque = HashSet::new();
    while let Some(current) = pending.pop() {
        for part in current.walk().filter_map(|arg| arg.as_type()) {
            let target = match part.kind() {
                ty::Adt(adt, _) => adt.did(),
                ty::Dynamic(predicates, _) => {
                    let Some(principal) = predicates.principal() else {
                        continue;
                    };
                    principal.def_id()
                }
                ty::Foreign(def) => *def,
                ty::Alias(.., alias) => {
                    let id = crate::compiler::alias_id(alias.kind);
                    let hidden = matches!(alias.kind, ty::AliasTyKind::Opaque { .. })
                        || (matches!(alias.kind, ty::AliasTyKind::Projection { .. })
                            && tcx.is_impl_trait_in_trait(id));
                    if !hidden {
                        symbols.insert(id);
                        continue;
                    }
                    if !opaque.insert(id) {
                        continue;
                    }
                    for (clause, _) in tcx.explicit_item_bounds(id).skip_binder() {
                        symbols.extend(bound_types(tcx, *clause, &mut pending, |_| false));
                    }
                    continue;
                }
                _ => continue,
            };
            symbols.insert(target);
        }
    }
    symbols
}

impl<'tcx> Collector<'_, 'tcx> {
    fn public_name(&self, definition: LocalDefId) -> String {
        let tcx = self.tcx;
        if let Some(implementation) = tcx.impl_of_assoc(definition.to_def_id())
            && let Some(adt) = tcx
                .type_of(implementation)
                .instantiate_identity()
                .skip_norm_wip()
                .ty_adt_def()
        {
            let owner = definition_path(tcx, adt.did());
            let name = tcx.item_name(definition.to_def_id());
            if tcx.impl_is_of_trait(implementation) {
                return format!(
                    "<{owner} as {}>::{name}",
                    definition_path(tcx, tcx.impl_trait_id(implementation))
                );
            }
            return format!("{owner}::{name}");
        }
        definition_path(tcx, definition.to_def_id())
    }

    fn api_record(&mut self, id: HirId, source: &str, def: DefId, span: Span, kind: &'static str) {
        let len = self.references.len();
        self.record(id, def, span, kind, Vec::new());
        if let Some(hit) = self.references.get_mut(len) {
            // Keep source_index bound to the actual declaration.
            hit.source = source.to_owned();
            // A restricted trait in a return signature is not callable
            // downstream. Its bounds can still flow through a subtrait.
            hit.restricted_trait = self.tcx.def_kind(def) == DefKind::Trait
                && !self.tcx.visibility(def).is_public()
                && self.tcx.def_kind(id.owner) != DefKind::Trait;
            // An exported name already identifies the selected binding.
            // An associated item's display name, in contrast, omits impl arguments.
            if self.tcx.def_kind(id.owner) == DefKind::Use {
                hit.source_key = crate::identity::Identity::Plain;
            }
        }
    }

    fn api_type(&mut self, id: HirId, source: &str, ty: Ty<'tcx>, span: Span, kind: &'static str) {
        for target in signature_types(self.tcx, ty) {
            self.api_record(id, source, target, span, kind);
        }
    }

    fn api_fn(
        &mut self,
        definition: LocalDefId,
        id: HirId,
        sig: hir::FnSig<'tcx>,
        kind: &'static str,
    ) {
        let source = self.public_name(definition);
        let signature = self
            .tcx
            .fn_sig(definition)
            .instantiate_identity()
            .skip_norm_wip()
            .skip_binder();
        for (ty, parameter) in signature.inputs().iter().zip(sig.decl.inputs) {
            self.api_type(id, &source, *ty, parameter.span, kind);
        }
        self.api_type(
            id,
            &source,
            signature.output(),
            sig.decl.output.span(),
            kind,
        );
    }

    fn api_value(&mut self, definition: LocalDefId, id: HirId, span: Span, kind: &'static str) {
        let ty = self
            .tcx
            .type_of(definition)
            .instantiate_identity()
            .skip_norm_wip();
        self.api_type(id, &self.public_name(definition), ty, span, kind);
    }

    fn api_bounds(&mut self, id: HirId, kind: &'static str) {
        let def = id.owner.def_id;
        let assoc = self.tcx.def_kind(def) == DefKind::AssocTy
            && self.tcx.impl_of_assoc(def.to_def_id()).is_none();
        let bounds = if assoc {
            self.tcx.explicit_item_bounds(def).skip_binder()
        } else {
            &[]
        };
        let clauses = crate::compiler::clauses(self.tcx, def).iter().chain(bounds);
        for &(clause, span) in clauses.clone() {
            let mut types = Vec::new();
            let mut targets = HashSet::new();
            // The left side of a written bound can itself expose types,
            // for example F::Pick<Input>: Default.
            if let ty::ClauseKind::Trait(t) = clause.kind().skip_binder() {
                types.push(t.trait_ref.self_ty());
            }
            // Fn(Input) -> Output also lowers to a FnOnce projection.
            // Only skip parent arguments already covered by this same bound.
            targets.extend(bound_types(self.tcx, clause, &mut types, |args| {
                clauses.clone().any(|&(other, site)| {
                    site.ctxt() == span.ctxt() && site.contains(span)
                        && matches!(other.kind().skip_binder(), ty::ClauseKind::Trait(t) if t.trait_ref.args == args)
                })
            }));
            for ty in types {
                targets.extend(signature_types(self.tcx, ty));
            }
            for target in targets {
                self.api_record(id, &self.public_name(def), target, span, kind);
            }
        }
    }

    pub(super) fn api_item(&mut self, item: &'tcx hir::Item<'tcx>) {
        let def = item.owner_id.def_id;
        let Some(kind) = api_kind(self.tcx, def) else {
            // A public subtrait can inherit an associated type through
            // a private supertrait. Only a reachable trait enables this edge.
            if self.tcx.def_kind(def) == DefKind::Trait {
                self.api_bounds(item.hir_id(), "usage_signature");
            }
            return;
        };
        if matches!(
            self.tcx.def_kind(def),
            DefKind::Fn
                | DefKind::Trait
                | DefKind::TraitAlias
                | DefKind::TyAlias
                | DefKind::Struct
                | DefKind::Enum
                | DefKind::Union
        ) {
            self.api_bounds(item.hir_id(), kind);
        }
        match item.kind {
            ItemKind::Fn { sig, .. } => self.api_fn(def, item.hir_id(), sig, kind),
            ItemKind::TyAlias(_, _, ty)
            | ItemKind::Static(_, _, ty, _)
            | ItemKind::Const(_, _, ty, _) => self.api_value(def, item.hir_id(), ty.span, kind),
            _ => {}
        }
    }

    pub(super) fn api_reexport(
        &mut self,
        id: HirId,
        source: String,
        target: DefId,
        span: Span,
        kind: &'static str,
        route: impl Iterator<Item = LocalDefId>,
    ) {
        // An anonymous trait can still bring extension methods into scope.
        if source.ends_with("::_")
            && !matches!(
                self.tcx.def_kind(target),
                DefKind::Trait | DefKind::TraitAlias
            )
        {
            return;
        }
        let index = self.references.len();
        self.api_record(id, &source, target, span, "usage_export");
        if let Some(hit) = self.references.get_mut(index) {
            hit.route = route
                .filter(|&def| self.tcx.def_kind(def) == DefKind::Use)
                .map(|def| {
                    self.tcx
                        .local_def_id_to_hir_id(def)
                        .owner
                        .def_id
                        .local_def_index
                        .as_u32()
                })
                .collect();
            hit.route.sort_unstable();
            hit.route.dedup();
        }
        match self.tcx.def_kind(target) {
            DefKind::Struct
            | DefKind::Union
            | DefKind::Enum
            | DefKind::Trait
            | DefKind::ForeignTy => self.api_record(id, &source, target, span, kind),
            DefKind::TyAlias => self.api_type(
                id,
                &source,
                self.tcx
                    .type_of(target)
                    .instantiate_identity()
                    .skip_norm_wip(),
                span,
                kind,
            ),
            _ => {}
        }
    }

    pub(super) fn api_field(&mut self, field: &'tcx hir::FieldDef<'tcx>) {
        let kind = api_kind(self.tcx, field.def_id).or_else(|| {
            // A returned type can expose a public field without a public
            // name. This edge is conditional on reaching the parent type.
            (self
                .tcx
                .effective_visibilities(())
                .is_reachable(field.def_id)
                && self.tcx.visibility(field.def_id).is_public())
            .then_some("usage_signature")
        });
        if let Some(kind) = kind {
            self.api_value(field.def_id, field.hir_id, field.ty.span, kind);
        }
        if field.safety.is_unsafe() {
            self.marker(field.hir_id, field.span, "unsafe");
        }
    }

    pub(super) fn api_impl_item(&mut self, item: &'tcx hir::ImplItem<'tcx>) {
        let def = item.owner_id.def_id;
        if let hir::ImplItemKind::Fn(sig, _) = item.kind
            && sig.header.is_unsafe()
        {
            self.marker(item.hir_id(), sig.span, "unsafe");
        }
        let Some(kind) = api_kind(self.tcx, def) else {
            return;
        };
        self.api_bounds(item.hir_id(), kind);
        match item.kind {
            hir::ImplItemKind::Fn(sig, _) => self.api_fn(def, item.hir_id(), sig, kind),
            hir::ImplItemKind::Type(ty) | hir::ImplItemKind::Const(ty, _) => {
                self.api_value(def, item.hir_id(), ty.span, kind)
            }
        }
    }

    pub(super) fn api_trait_item(&mut self, item: &'tcx hir::TraitItem<'tcx>) {
        let def = item.owner_id.def_id;
        if let hir::TraitItemKind::Fn(sig, _) = item.kind
            && sig.header.is_unsafe()
        {
            self.marker(item.hir_id(), sig.span, "unsafe");
        }
        let Some(kind) = api_kind(self.tcx, def) else {
            return;
        };
        self.api_bounds(item.hir_id(), kind);
        match item.kind {
            hir::TraitItemKind::Fn(sig, _) => self.api_fn(def, item.hir_id(), sig, kind),
            hir::TraitItemKind::Type(_, Some(ty)) | hir::TraitItemKind::Const(ty, ..) => {
                self.api_value(def, item.hir_id(), ty.span, kind)
            }
            _ => {}
        }
    }
}
