use super::Collector;
use crate::symbols::{api_kind, definition_path};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::Span;
use std::collections::HashSet;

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
                        match clause.kind().skip_binder() {
                            ty::ClauseKind::Trait(p) => {
                                let tr = p.trait_ref;
                                if Some(tr.def_id) != tcx.lang_items().sized_trait() {
                                    symbols.insert(tr.def_id);
                                }
                                pending.extend(tr.args.types().skip(1));
                            }
                            ty::ClauseKind::Projection(p) => pending.extend(p.term.as_type()),
                            _ => {}
                        }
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

    pub(super) fn api_item(&mut self, item: &'tcx hir::Item<'tcx>) {
        let def = item.owner_id.def_id;
        let Some(kind) = api_kind(self.tcx, def) else {
            return;
        };
        match item.kind {
            ItemKind::Fn { sig, .. } => self.api_fn(def, item.hir_id(), sig, kind),
            ItemKind::TyAlias(_, _, ty)
            | ItemKind::Static(_, _, ty, _)
            | ItemKind::Const(_, _, ty, _) => self.api_value(def, item.hir_id(), ty.span, kind),
            _ => {}
        }
    }

    pub(super) fn api_import(&mut self, import: &crate::compiler::Import<'tcx>) {
        let &crate::compiler::Import {
            id,
            def,
            path,
            alias,
            ..
        } = import;
        let Some(kind) = api_kind(self.tcx, def) else {
            return;
        };
        // An export can be a private intermediate hop to a different
        // public alias. Only a public destination exposes this leaf.
        let destination = self.tcx.parent_module(id).to_local_def_id();
        if !self.tcx.effective_visibilities(()).is_exported(destination) {
            return;
        }
        let module = definition_path(self.tcx, destination.to_def_id());
        for res in path.res.present_items() {
            let Some(target) = res.opt_def_id() else {
                continue;
            };
            match alias {
                Some(name) => self.api_reexport(
                    id,
                    format!("{module}::{}", name.name),
                    target,
                    name.span,
                    kind,
                ),
                None if matches!(self.tcx.def_kind(target), DefKind::Mod | DefKind::Enum) => {
                    for child in self.tcx.module_children_local(destination) {
                        if child.vis.is_public()
                            && crate::compiler::direct(child).and_then(|link| link.id())
                                == Some(def.to_def_id())
                            && let Some(def) = child.res.opt_def_id()
                        {
                            self.api_reexport(
                                id,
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

    fn api_reexport(
        &mut self,
        id: HirId,
        source: String,
        target: DefId,
        span: Span,
        kind: &'static str,
    ) {
        // An anonymous trait can still bring extension methods into scope.
        if !source.ends_with("::_")
            || matches!(
                self.tcx.def_kind(target),
                DefKind::Trait | DefKind::TraitAlias
            )
        {
            self.api_record(id, &source, target, span, "usage_export");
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
            .then_some("usage_field")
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
            hir::TraitItemKind::Type(_, Some(ty)) | hir::TraitItemKind::Const(ty, ..) => {
                self.api_value(def, item.hir_id(), ty.span, kind)
            }
            _ => {}
        }
    }
}
