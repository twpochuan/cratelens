use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::TyCtxt;
use serde::Serialize;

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
    if matches!(tcx.def_kind(id), DefKind::Macro(..))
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

// Record usable paths in addition to the definition a reference resolves to.
pub(crate) fn add_routes(tcx: TyCtxt<'_>, target: DefId, via: &mut Vec<String>) -> String {
    via.extend(exported_macro(tcx, target));
    let target_module = module_of(tcx, target);
    if tcx.is_foreign_item(target)
        && tcx.def_kind(tcx.parent(tcx.parent(target))) == DefKind::Mod
        && let Some(name) = tcx.opt_item_name(target)
    {
        via.push(format!("{target_module}::{name}"));
    }
    target_module
}

fn module_of(tcx: TyCtxt<'_>, mut definition: DefId) -> String {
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
    let id = definition.to_def_id();
    let mut hidden = tcx.is_doc_hidden(id);
    // Trait impl members are exposed through the trait and its public self type.
    let exposed = if let Some(implementation) = tcx.impl_of_assoc(definition.to_def_id()) {
        let self_ty = tcx
            .type_of(implementation)
            .instantiate_identity()
            .skip_norm_wip();
        hidden |= tcx.is_doc_hidden(implementation)
            || self_ty
                .peel_refs()
                .ty_adt_def()
                .is_some_and(|adt| tcx.is_doc_hidden(adt.did()));
        let self_public = self_ty
            .ty_adt_def()
            .is_some_and(|adt| adt.did().as_local().is_none_or(|id| vis.is_exported(id)))
            || vis.is_reachable(definition);
        if tcx.impl_is_of_trait(implementation) {
            hidden |= tcx.is_doc_hidden(tcx.impl_trait_id(implementation));
            self_public
                && tcx
                    .impl_trait_id(implementation)
                    .as_local()
                    .is_none_or(|id| tcx.visibility(id).is_public())
        } else {
            // A public subtrait can expose an associated value even
            // when its nominal type has no exported path.
            tcx.visibility(definition).is_public()
                && (self_public
                    || self_ty
                        .ty_adt_def()
                        .is_some_and(|adt| tcx.visibility(adt.did()).is_public()))
        }
    } else {
        // A visible export bypasses a hidden module, but members of
        // an explicitly hidden type or trait still belong to that item.
        let parent = tcx.opt_parent(id);
        hidden |= parent.is_some_and(|p| tcx.def_kind(p) != DefKind::Mod && tcx.is_doc_hidden(p));
        vis.is_exported(definition)
            || (vis.is_reachable(definition)
                && ((matches!(tcx.def_kind(definition), DefKind::Field | DefKind::Variant)
                    && tcx.visibility(definition).is_public())
                    || parent.is_some_and(|p| tcx.def_kind(p) == DefKind::Trait)))
    };
    exposed.then_some(if hidden { "api_hidden" } else { "api" })
}

pub(crate) fn symbol(tcx: TyCtxt<'_>, owner: DefId) -> (String, u32) {
    (
        format!("{:?}", tcx.stable_crate_id(owner.krate)),
        owner.index.as_u32(),
    )
}

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct FactoryTrait {
    path: String,
    // Only indirect access needs a method in this unit and its owning trait.
    indirect_method: Option<u32>,
    receiver_trait: Option<(String, u32)>,
    requires_sized_self: bool,
    default_body: bool,
}

// The implementation belongs to the parent trait. A visible subtrait
// can make it callable, but does not change which trait must be allowed.
pub(crate) fn construct_trait(tcx: TyCtxt<'_>, mut definition: DefId) -> Option<FactoryTrait> {
    while tcx.def_kind(definition) != DefKind::Mod {
        if let Some(implementation) = tcx.impl_of_assoc(definition)
            && tcx.impl_is_of_trait(implementation)
        {
            let exposed = api_kind(tcx, definition.as_local()?).is_some();
            let id = tcx.impl_trait_id(implementation);
            if !exposed && !tcx.visibility(id).is_public() {
                return None;
            }
            let indirect_method = (!exposed
                || id
                    .as_local()
                    .is_some_and(|local| !tcx.effective_visibilities(()).is_exported(local)))
            .then_some(definition.index.as_u32());
            let requires_sized_self = indirect_method.is_some()
                && tcx
                    .opt_associated_item(definition)
                    .and_then(|item| item.trait_item_def_id())
                    .is_some_and(|item| tcx.generics_require_sized_self(item));
            return Some(FactoryTrait {
                path: definition_path(tcx, id),
                indirect_method,
                receiver_trait: indirect_method.map(|_| symbol(tcx, id)),
                requires_sized_self,
                default_body: false,
            });
        }
        if tcx.def_kind(definition) == DefKind::AssocFn
            && let Some(id) = tcx.trait_of_assoc(definition)
            && tcx.visibility(id).is_public()
        {
            return Some(FactoryTrait {
                path: definition_path(tcx, id),
                indirect_method: Some(definition.index.as_u32()),
                receiver_trait: Some(symbol(tcx, id)),
                requires_sized_self: tcx.generics_require_sized_self(definition),
                default_body: true,
            });
        }
        definition = tcx.opt_parent(definition)?;
    }
    None
}

// Add the actual paths used by selectors. Keep a historical deny path
// separate so it cannot become a binding or a new permission.
pub(crate) fn add_type_paths(
    tcx: TyCtxt<'_>,
    target: DefId,
    path: &str,
    via: &mut Vec<String>,
) -> Option<String> {
    let kind = tcx.def_kind(target);
    let is_core = |def: DefId| {
        tcx.lang_items()
            .sized_trait()
            .is_some_and(|id| id.krate == def.krate)
    };
    // Rust moved std::io::Error and the std::io::Result alias into core.
    // A local crate named core is not proof of the standard definition.
    let previous = match (kind, path) {
        (DefKind::Struct, "core::io::error::Error")
        | (DefKind::TyAlias, "core::io::error::Result")
            if is_core(target) =>
        {
            Some(path.replacen("core::", "std::", 1))
        }
        _ => None,
    };
    let owner = if kind == DefKind::TyAlias {
        target
    } else {
        let Some(implementation) = tcx.impl_of_assoc(target) else {
            return previous;
        };
        implementation
    };
    let ty = tcx.type_of(owner).instantiate_identity().skip_norm_wip();
    let Some(adt) = ty.ty_adt_def() else {
        return previous;
    };
    let mut name = definition_path(tcx, adt.did());
    let moved = name == "core::io::error::Error" && is_core(adt.did());
    if owner != target {
        name.push_str("::");
        name.push_str(tcx.item_name(target).as_str());
    }
    let previous = if moved {
        Some(name.replacen("core::", "std::", 1))
    } else {
        previous
    };
    via.push(name);
    previous
}

// Method syntax and generic dispatch can omit the trait's public spelling.
// Only a public export of that very trait in a public ancestor is evidence.
pub(crate) fn os_export(tcx: TyCtxt<'_>, target: DefId) -> Option<String> {
    let id = match tcx.def_kind(target) {
        DefKind::Trait => target,
        DefKind::AssocFn => {
            let item = tcx
                .opt_associated_item(target)?
                .trait_item_def_id()
                .unwrap_or(target);
            tcx.trait_of_assoc(item)?
        }
        _ => return None,
    };
    if id.is_local() || tcx.crate_name(id.krate) != rustc_span::sym::std {
        return None;
    }
    let path = definition_path(tcx, id);
    if !(path.starts_with("std::os::unix::") || path.starts_with("std::os::windows::"))
        || !tcx
            .used_crate_source(id.krate)
            .paths()
            .any(|p| p.starts_with(tcx.sess.opts.sysroot.path()))
    {
        return None;
    }
    let name = tcx.item_name(id);
    let mut module = tcx.parent(id);
    while !module.is_crate_root() {
        if tcx.visibility(module).is_public()
            && tcx.module_children(module).iter().any(|child| {
                child.ident.name == name
                    && child.vis.is_public()
                    && child.res.opt_def_id() == Some(id)
            })
            && std::iter::successors(tcx.opt_parent(module), |p| tcx.opt_parent(*p))
                .all(|p| p.is_crate_root() || tcx.visibility(p).is_public())
        {
            let mut public = format!("{}::{name}", definition_path(tcx, module));
            if id != target {
                public.push_str("::");
                public.push_str(tcx.item_name(target).as_str());
            }
            return Some(public);
        }
        module = tcx.parent(module);
    }
    None
}
