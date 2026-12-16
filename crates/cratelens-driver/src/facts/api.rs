use super::Collector;
use super::bounds::{Exposures, input_types, result_types, signature_types, written};
use crate::symbols::{api_kind, definition_path};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind};
use rustc_middle::ty::TypeVisitableExt;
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

    fn api_record(
        &mut self,
        id: HirId,
        source: &str,
        def: DefId,
        position: (HirId, Span),
        kind: &'static str,
    ) {
        let len = self.references.len();
        self.record_at(id, def, position, kind, Vec::new());
        if let Some(hit) = self.references.get_mut(len) {
            // Keep source_index bound to the actual declaration.
            hit.source = source.to_owned();
            hit.uncertain_parameter = self.parameters.get(&id) == Some(&None);
            // A restricted trait in a return signature is not callable
            // downstream. Its bounds can still flow through a subtrait.
            hit.restricted_trait =
                self.tcx.def_kind(def) == DefKind::Trait && !self.tcx.visibility(def).is_public();
            // An exported name already identifies the selected binding.
            // An associated item's display name, in contrast, omits impl arguments.
            if self.tcx.def_kind(id.owner) == DefKind::Use {
                hit.source_key = crate::identity::Identity::Plain;
            }
        }
    }

    fn signature(
        &mut self,
        id: HirId,
        source: &str,
        position: (HirId, Span),
        kind: &'static str,
        types: Exposures<'tcx>,
    ) {
        let receiver = self.tcx.impl_of_assoc(id.owner.to_def_id()).map(|owner| {
            self.tcx
                .type_of(owner)
                .instantiate_identity()
                .skip_norm_wip()
        });
        let tcx = self.tcx;
        let def = id.owner.to_def_id();
        for (target, parts) in types.definitions {
            let len = self.references.len();
            self.api_record(id, source, target, position, kind);
            let Some(hit) = self.references.get_mut(len) else {
                continue;
            };
            hit.restricted_trait |= types.restricted;
            hit.returned_object = types.returned_object == Some(target);
            hit.unresolved_projection = types.unresolved.contains(&target);
            if parts.is_empty() {
                continue;
            }
            // A default such as B = Wrap<A> can refer to many specializations.
            // Anonymous imports supply lookup only for the existing impls.
            if tcx.def_kind(def) == DefKind::Trait
                && let hir::Node::GenericParam(param) = tcx.hir_node(id)
                && let default = tcx
                    .type_of(param.def_id)
                    .instantiate_identity()
                    .skip_norm_wip()
                && default.ty_adt_def().is_some_and(|adt| adt.did() == target)
                && let Some(index) = tcx
                    .generics_of(def)
                    .param_def_id_to_index(tcx, param.def_id.to_def_id())
            {
                hit.trait_default = true;
                let mut instances = Vec::new();
                let concrete = tcx.all_impls(def).all(|imp| {
                    let tr = tcx
                        .impl_trait_ref(imp)
                        .instantiate_identity()
                        .skip_norm_wip();
                    let arg = tr.args.type_at(index as usize);
                    if arg.has_non_region_param() || arg.has_aliases() {
                        return false;
                    }
                    instances.extend(arg.walk().filter_map(|part| {
                        let ty = part.as_type()?;
                        (ty.ty_adt_def()?.did() == target).then_some(ty)
                    }));
                    true
                });
                if concrete {
                    hit.api_instances = instances
                        .into_iter()
                        .map(|ty| crate::usage::instance(tcx, ty))
                        .collect();
                }
            } else {
                // Returning Self does not open new specializations.
                hit.api_instances = parts
                    .into_iter()
                    .filter(|&part| !target.is_local() || Some(part) != receiver)
                    .map(|ty| crate::usage::instance(tcx, ty))
                    .collect();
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
            .skip_norm_wip();
        // Instantiate only this signature's lifetimes. Nested binders
        // can still prevent normalization of an associated type.
        let signature = self.tcx.instantiate_bound_regions_with_erased(signature);
        for (ty, parameter) in signature.inputs().iter().zip(sig.decl.inputs) {
            self.signature(
                parameter.hir_id,
                &source,
                (parameter.hir_id, parameter.span),
                kind,
                input_types(self.tcx, definition, *ty),
            );
        }
        if let hir::FnRetTy::Return(output) = sig.decl.output {
            self.signature(
                id,
                &source,
                (id, output.span),
                kind,
                result_types(self.tcx, definition.to_def_id(), signature.output()),
            );
        }
    }

    fn api_value(&mut self, definition: LocalDefId, id: HirId, span: Span, kind: &'static str) {
        let ty = self
            .tcx
            .type_of(definition)
            .instantiate_identity()
            .skip_norm_wip();
        let source = self.public_name(definition);
        self.signature(
            id,
            &source,
            (id, span),
            kind,
            signature_types(self.tcx, definition.to_def_id(), ty),
        );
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
                    self.signature(
                        param.hir_id,
                        &source,
                        (param.hir_id, ty.span),
                        kind,
                        signature_types(self.tcx, def.to_def_id(), ty_ref),
                    );
                }
            }
        }
        let mut bounds = written(self.tcx, def);
        // Inherent predicates constrain each available member.
        if let Some(parent) = self.tcx.impl_of_assoc(def.to_def_id())
            && !self.tcx.impl_is_of_trait(parent)
        {
            bounds.extend(written(self.tcx, parent.expect_local()));
        }
        for (position, targets, inherited) in bounds {
            let start = self.references.len();
            self.signature(id, &source, position, kind, targets);
            if inherited {
                for hit in &mut self.references[start..] {
                    hit.restricted_trait = false;
                }
            }
        }
    }

    pub(super) fn api_item(&mut self, item: &'tcx hir::Item<'tcx>) {
        let def = item.owner_id.def_id;
        let Some(kind) = api_kind(self.tcx, def) else {
            // A public subtrait can inherit an associated type through
            // a private supertrait. Only a reachable trait enables this edge.
            if self.tcx.def_kind(def) == DefKind::Trait {
                let kind = if self.tcx.is_doc_hidden(def.to_def_id()) {
                    "api_hidden"
                } else {
                    "api"
                };
                self.api_bounds(item.hir_id(), kind);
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

    pub(super) fn api_foreign(&mut self, item: &'tcx hir::ForeignItem<'tcx>) {
        let def = item.owner_id.def_id;
        let Some(kind) = api_kind(self.tcx, def) else {
            return;
        };
        match item.kind {
            hir::ForeignItemKind::Fn(sig, ..) => self.api_fn(def, item.hir_id(), sig, kind),
            hir::ForeignItemKind::Static(ty, ..) => {
                self.api_value(def, item.hir_id(), ty.span, kind)
            }
            hir::ForeignItemKind::Type => {}
        }
    }

    pub(super) fn api_import(
        &mut self,
        import: &crate::compiler::Import<'tcx>,
        target: DefId,
        route: &HashSet<LocalDefId>,
        upstream: &[(String, String)],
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
                (format!("{module}::{}", name.name), name.span),
                target,
                kind,
                route.iter().copied(),
                upstream.to_vec(),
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
                            (format!("{module}::{}", child.ident.name), path.span),
                            member,
                            kind,
                            route.iter().copied().chain(links),
                            upstream
                                .iter()
                                .cloned()
                                .chain(self.upstream_bindings(child, ""))
                                .collect(),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn api_reexport(
        &mut self,
        id: HirId,
        (source, span): (String, Span),
        target: DefId,
        kind: &'static str,
        route: impl Iterator<Item = LocalDefId>,
        upstream: Vec<(String, String)>,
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
        let edge = if kind == "api_hidden" {
            "usage_hidden"
        } else {
            "usage_export"
        };
        let index = self.references.len();
        self.api_record(id, &source, target, (id, span), edge);
        if let Some(hit) = self.references.get_mut(index) {
            hit.upstream = upstream;
            hit.import_route(self.tcx, route);
        }
        match self.tcx.def_kind(target) {
            DefKind::Struct
            | DefKind::Union
            | DefKind::Enum
            | DefKind::Trait
            | DefKind::ForeignTy => self.api_record(id, &source, target, (id, span), kind),
            DefKind::TyAlias => {
                let ty = self
                    .tcx
                    .type_of(target)
                    .instantiate_identity()
                    .skip_norm_wip();
                self.signature(
                    id,
                    &source,
                    (id, span),
                    kind,
                    signature_types(self.tcx, target, ty),
                );
            }
            _ => {}
        }
    }

    pub(super) fn api_field(&mut self, field: &'tcx hir::FieldDef<'tcx>) {
        if let Some(kind) = api_kind(self.tcx, field.def_id) {
            let start = self.references.len();
            self.api_value(field.def_id, field.hir_id, field.ty.span, kind);
            // The HIR owner is the enum, but only the selected variant
            // necessarily exports this field.
            for hit in &mut self.references[start..] {
                hit.source_index = field.def_id.local_def_index.as_u32();
            }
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
