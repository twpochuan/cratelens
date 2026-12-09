use super::{Collector, definition_path};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind, UseKind};
use rustc_middle::ty::{self, Ty};
use rustc_span::Span;
use std::collections::HashSet;

impl<'tcx> Collector<'_, 'tcx> {
    pub(super) fn api_kind(&self, definition: LocalDefId) -> Option<&'static str> {
        let tcx = self.tcx;
        let vis = tcx.effective_visibilities(());
        // Trait impl members are exposed through the trait and its public self type.
        let exposed = if let Some(implementation) = tcx.impl_of_assoc(definition.to_def_id()) {
            let self_ty = tcx
                .type_of(implementation)
                .instantiate_identity()
                .skip_norm_wip();
            let self_public = self_ty
                .ty_adt_def()
                .is_some_and(|adt| adt.did().as_local().is_none_or(|id| vis.is_exported(id)))
                || vis.is_reachable(definition);
            if tcx.impl_is_of_trait(implementation) {
                self_public
                    && tcx
                        .impl_trait_id(implementation)
                        .as_local()
                        .is_none_or(|id| vis.is_exported(id))
            } else {
                self_public && tcx.visibility(definition).is_public()
            }
        } else {
            vis.is_exported(definition)
        };
        if !exposed {
            return None;
        }
        let hidden_path = |def| {
            std::iter::successors(Some(def), |id| tcx.opt_parent(*id))
                .any(|id| tcx.is_doc_hidden(id))
        };
        let hidden = hidden_path(definition.to_def_id())
            || tcx
                .impl_of_assoc(definition.to_def_id())
                .is_some_and(|implementation| {
                    tcx.type_of(implementation)
                        .instantiate_identity()
                        .skip_norm_wip()
                        .ty_adt_def()
                        .is_some_and(|adt| hidden_path(adt.did()))
                        || (tcx.impl_is_of_trait(implementation)
                            && hidden_path(tcx.impl_trait_id(implementation)))
                });
        Some(if hidden { "api_hidden" } else { "api" })
    }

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
            hit.source = source.to_owned();
        }
    }

    fn api_type(&mut self, id: HirId, source: &str, ty: Ty<'tcx>, span: Span, kind: &'static str) {
        let mut symbols = HashSet::new();
        for part in ty.walk().filter_map(|arg| arg.as_type()) {
            match part.kind() {
                ty::Adt(adt, _) => {
                    symbols.insert(adt.did());
                }
                ty::Dynamic(predicates, _) => {
                    if let Some(trait_ref) = predicates.principal() {
                        symbols.insert(trait_ref.def_id());
                    }
                }
                ty::Foreign(def) => {
                    symbols.insert(*def);
                }
                ty::Alias(alias) => {
                    symbols.insert(alias.kind.def_id());
                }
                _ => {}
            }
        }
        for target in symbols {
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

    pub(super) fn api_item(&mut self, item: &'tcx hir::Item<'tcx>) {
        let def = item.owner_id.def_id;
        let Some(kind) = self.api_kind(def) else {
            return;
        };
        match item.kind {
            ItemKind::Fn { sig, .. } => self.api_fn(def, item.hir_id(), sig, kind),
            ItemKind::TyAlias(_, _, ty)
            | ItemKind::Static(_, _, ty, _)
            | ItemKind::Const(_, _, ty, _) => self.api_value(def, item.hir_id(), ty.span, kind),
            ItemKind::Use(path, use_kind) => {
                let module =
                    definition_path(self.tcx, self.tcx.parent_module(item.hir_id()).to_def_id());
                for res in path.res.present_items() {
                    let Some(target) = res.opt_def_id() else {
                        continue;
                    };
                    match use_kind {
                        UseKind::Single(name) => self.api_reexport(
                            item.hir_id(),
                            format!("{module}::{}", name.name),
                            target,
                            name.span,
                            kind,
                        ),
                        UseKind::Glob if self.tcx.def_kind(target) == DefKind::Mod => {
                            let destination =
                                self.tcx.parent_module(item.hir_id()).to_local_def_id();
                            for child in self.tcx.module_children_local(destination) {
                                if child.vis.is_public()
                                    && child
                                        .reexport_chain
                                        .iter()
                                        .any(|r| r.id() == Some(item.owner_id.to_def_id()))
                                    && let Some(def) = child.res.opt_def_id()
                                {
                                    self.api_reexport(
                                        item.hir_id(),
                                        format!("{module}::{}", child.ident.name),
                                        def,
                                        path.span,
                                        kind,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn api_reexport(
        &mut self,
        id: HirId,
        source: String,
        target: DefId,
        span: Span,
        kind: &'static str,
    ) {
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
        if let Some(kind) = self.api_kind(field.def_id) {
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
        let Some(kind) = self.api_kind(def) else {
            return;
        };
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
        let Some(kind) = self.api_kind(def) else {
            return;
        };
        if let hir::TraitItemKind::Type(bounds, _) = item.kind {
            for bound in bounds {
                if let Some(target) = bound.trait_ref().and_then(hir::TraitRef::trait_def_id) {
                    self.api_record(
                        item.hir_id(),
                        &self.public_name(def),
                        target,
                        bound.span(),
                        kind,
                    );
                }
            }
        }
        match item.kind {
            hir::TraitItemKind::Fn(sig, _) => self.api_fn(def, item.hir_id(), sig, kind),
            hir::TraitItemKind::Type(_, Some(ty)) | hir::TraitItemKind::Const(ty, _, _) => {
                self.api_value(def, item.hir_id(), ty.span, kind)
            }
            _ => {}
        }
    }
}
