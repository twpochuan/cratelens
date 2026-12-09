use crate::symbols::{api_kind, definition_path};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
use rustc_middle::ty::TyCtxt;
use serde::Serialize;

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Declaration {
    pub candidate: bool,
    pub exposed_by: Option<String>,
    pub owner_type: Option<(String, String)>,
    pub roots: Vec<&'static str>,
    pub trait_member: Option<(String, String)>,
}

pub(crate) fn declaration(tcx: TyCtxt<'_>, id: DefId) -> Option<Declaration> {
    let local = id.as_local()?;
    let kind = tcx.def_kind(id);
    let candidate = matches!(
        kind,
        DefKind::Fn
            | DefKind::AssocFn
            | DefKind::Const { .. }
            | DefKind::Static { .. }
            | DefKind::TyAlias
            | DefKind::Trait
            | DefKind::TraitAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocConst { .. }
            | DefKind::AssocTy
            | DefKind::Macro(..)
    );
    let mut roots = Vec::new();
    if tcx.entry_fn(()).is_some_and(|(entry, _)| entry == id) {
        roots.push("entry");
    }
    if rustc_hir::find_attr!(
        tcx.hir_attrs(tcx.local_def_id_to_hir_id(local)),
        RustcTestMarker(..)
    ) {
        roots.push("test");
    }
    if kind.has_codegen_attrs() {
        let attrs = tcx.codegen_fn_attrs(id);
        if attrs.contains_extern_indicator()
            || attrs
                .flags
                .intersects(CodegenFnAttrFlags::USED_COMPILER | CodegenFnAttrFlags::USED_LINKER)
        {
            roots.push("exported-symbol");
        }
    }
    let symbol = |owner: DefId| {
        (
            format!("{:?}", tcx.stable_crate_id(owner.krate)),
            definition_path(tcx, owner),
        )
    };
    let owner_type = if let Some(implementation) = tcx.impl_of_assoc(id) {
        tcx.type_of(implementation)
            .instantiate_identity()
            .skip_norm_wip()
            .ty_adt_def()
            .map(|adt| adt.did())
    } else {
        tcx.opt_parent(id).filter(|p| {
            matches!(
                tcx.def_kind(*p),
                DefKind::Enum | DefKind::Struct | DefKind::Union | DefKind::Trait
            )
        })
    };
    let public = api_kind(tcx, local).is_some();
    let exposed_by = public
        .then(|| owner_type.or_else(|| tcx.opt_parent(id)))
        .flatten()
        .filter(|p| p.is_local())
        .map(|p| definition_path(tcx, p));
    if public {
        roots.push("publishable-api");
    }
    let trait_member = tcx
        .opt_associated_item(id)
        .and_then(|a| a.trait_item_def_id())
        .map(|declared| {
            // External code or compiler-inserted trait calls can invoke a foreign trait implementation.
            if !declared.is_local() {
                roots.push("potential-external-trait-dispatch");
            }
            (
                format!("{:?}", tcx.stable_crate_id(declared.krate)),
                definition_path(tcx, declared),
            )
        });
    Some(Declaration {
        candidate,
        roots,
        trait_member,
        owner_type: owner_type.map(symbol),
        exposed_by,
    })
}
