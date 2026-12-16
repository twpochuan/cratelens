use super::Collector;
use super::bounds::{input_types, result_types, signature_types, written};
use crate::symbols::{api_kind, definition_path};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind};
use rustc_span::Span;

use std::collections::HashSet;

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
            hit.uncertain_parameter = self.parameters.get(&id) == Some(&None);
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
            for target in input_types(self.tcx, definition, *ty) {
                self.api_record(parameter.hir_id, &source, target, parameter.span, kind);
            }
        }
        if let hir::FnRetTy::Return(output) = sig.decl.output {
            let (symbols, restricted) = result_types(self.tcx, signature.output());
            let start = self.references.len();
            for target in symbols {
                self.api_record(id, &source, target, output.span, kind);
            }
            if restricted {
                for hit in &mut self.references[start..] {
                    hit.restricted_trait = true;
                }
            }
        }
    }

    fn api_value(&mut self, definition: LocalDefId, id: HirId, span: Span, kind: &'static str) {
        let ty = self
            .tcx
            .type_of(definition)
            .instantiate_identity()
            .skip_norm_wip();
        let source = self.public_name(definition);
        for target in signature_types(self.tcx, ty) {
            self.api_record(id, &source, target, span, kind);
        }
    }

    fn api_bounds(&mut self, id: HirId, kind: &'static str) {
        let def = id.owner.def_id;
        let source = self.public_name(def);
        if let Some(generics) = self.tcx.hir_get_generics(def) {
            for param in generics.params {
                if let hir::GenericParamKind::Type {
                    default: Some(ty), ..
                } = param.kind
                {
                    let ty_ref = self
                        .tcx
                        .type_of(param.def_id)
                        .instantiate_identity()
                        .skip_norm_wip();
                    for target in signature_types(self.tcx, ty_ref) {
                        self.api_record(param.hir_id, &source, target, ty.span, kind);
                    }
                }
            }
        }
        for (bound, span, targets) in written(self.tcx, def) {
            for target in targets {
                self.api_record(bound, &source, target, span, kind);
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

    pub(super) fn api_import(
        &mut self,
        import: &crate::compiler::Import<'tcx>,
        target: DefId,
        route: &HashSet<LocalDefId>,
    ) {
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
        match alias {
            Some(name) => self.api_reexport(
                id,
                format!("{module}::{}", name.name),
                target,
                name.span,
                kind,
                route.iter().copied(),
            ),
            None if matches!(self.tcx.def_kind(target), DefKind::Mod | DefKind::Enum) => {
                for child in self.tcx.module_children_local(destination) {
                    if child.vis.is_public()
                        && crate::compiler::direct(child).and_then(|link| link.id())
                            == Some(def.to_def_id())
                        && let Some(member) = child.res.opt_def_id()
                    {
                        // The glob prefix and the selected member can both come
                        // from macros. The child carries only the latter chain.
                        let links = self.glob_route(child, member);
                        self.api_reexport(
                            id,
                            format!("{module}::{}", child.ident.name),
                            member,
                            path.span,
                            kind,
                            route.iter().copied().chain(links),
                        );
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
            hit.import_route(self.tcx, route);
        }
        match self.tcx.def_kind(target) {
            DefKind::Struct
            | DefKind::Union
            | DefKind::Enum
            | DefKind::Trait
            | DefKind::ForeignTy => self.api_record(id, &source, target, span, kind),
            DefKind::TyAlias => {
                let ty = self
                    .tcx
                    .type_of(target)
                    .instantiate_identity()
                    .skip_norm_wip();
                for symbol in signature_types(self.tcx, ty) {
                    self.api_record(id, &source, symbol, span, kind);
                }
            }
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
