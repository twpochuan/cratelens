use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::TyCtxt;

pub(crate) fn definition_path(tcx: TyCtxt<'_>, id: DefId) -> String {
    format!(
        "{}{}",
        tcx.crate_name(id.krate),
        tcx.def_path(id).to_string_no_crate_verbose()
    )
}

// An exported macro has a public crate-root binding even if it was
// declared inside a private module. Keep its definition path as well.
pub(crate) fn exported_macro(tcx: TyCtxt<'_>, id: DefId) -> Option<String> {
    if matches!(tcx.def_kind(id), rustc_hir::def::DefKind::Macro(..))
        && rustc_hir::find_attr!(tcx, id, MacroExport { .. })
    {
        return Some(format!(
            "{}::{}",
            tcx.crate_name(id.krate),
            tcx.opt_item_name(id)?
        ));
    }
    None
}

pub(crate) fn module_of(tcx: TyCtxt<'_>, mut definition: DefId) -> String {
    while tcx.def_kind(definition) != DefKind::Mod {
        let Some(parent) = tcx.opt_parent(definition) else {
            break;
        };
        definition = parent;
    }
    definition_path(tcx, definition)
}

pub(crate) fn api_kind(tcx: TyCtxt<'_>, definition: LocalDefId) -> Option<&'static str> {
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
            || (vis.is_reachable(definition)
                && tcx
                    .opt_parent(definition.to_def_id())
                    .is_some_and(|p| tcx.def_kind(p) == rustc_hir::def::DefKind::Trait))
    };
    if !exposed {
        return None;
    }
    let hidden_path = |def| {
        std::iter::successors(Some(def), |id| tcx.opt_parent(*id)).any(|id| tcx.is_doc_hidden(id))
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
