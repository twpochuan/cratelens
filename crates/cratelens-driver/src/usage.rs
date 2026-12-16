use crate::symbols::api_kind;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
use rustc_middle::ty::TyCtxt;
use rustc_span::kw;
use serde::Serialize;

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Declaration {
    pub candidate: bool,
    pub derived_in: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_in: Option<(u32, String)>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub written_macro: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub generated_by: Vec<(String, u32)>,
    pub exposed_by: Option<u32>,
    pub owner_type: Option<(String, u32)>,
    pub roots: Vec<&'static str>,
    pub trait_member: Option<(String, u32)>,
}

fn written_parent(tcx: TyCtxt<'_>, id: DefId) -> Option<DefId> {
    // Async bodies, closures and inline constants share their enclosing
    // HIR owner. Use the same parent as the recorded edges.
    let parent = tcx
        .local_def_id_to_hir_id(tcx.opt_parent(id)?.as_local()?)
        .owner
        .to_def_id();
    let kind = tcx.def_kind(parent);
    if kind == DefKind::Mod {
        // Only modules nested in a body need an enclosing anchor.
        return std::iter::successors(Some(parent), |id| tcx.opt_parent(*id))
            .take(32)
            .any(|p| tcx.def_kind(p) != DefKind::Mod)
            .then_some(parent);
    }
    if matches!(
        kind,
        DefKind::Fn | DefKind::AssocFn | DefKind::Static { .. }
    ) || crate::compiler::constant(kind)
    {
        return Some(parent);
    }
    // A local type may have its own inherent method. Do not infer
    // equality across specialized receivers or trait implementations.
    if matches!(kind, DefKind::Impl { .. })
        && tcx.def_kind(tcx.parent(parent)) != DefKind::Mod
        && !tcx.impl_is_of_trait(parent)
        && let rustc_middle::ty::Adt(adt, args) = tcx
            .type_of(parent)
            .instantiate_identity()
            .skip_norm_wip()
            .kind()
        && adt.did().is_local()
        && args.is_empty()
    {
        return Some(adt.did());
    }
    None
}

pub(crate) fn declaration(
    tcx: TyCtxt<'_>,
    id: DefId,
    mut route: impl FnMut(rustc_span::ExpnId),
) -> Option<Declaration> {
    let local = id.as_local()?;
    let kind = tcx.def_kind(id);
    let candidate = matches!(
        kind,
        DefKind::Fn
            | DefKind::AssocFn
            | DefKind::Static { .. }
            | DefKind::TyAlias
            | DefKind::Trait
            | DefKind::TraitAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocTy
            | DefKind::Macro(..)
    ) || (crate::compiler::constant(kind)
        && tcx
            .opt_item_name(id)
            .is_some_and(|name| name != kw::Underscore));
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
            owner.index.as_u32(),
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
    // Imports have separate resolved export edges, including glob leaves.
    let public = kind != DefKind::Use && api_kind(tcx, local).is_some();
    // A public subtrait can make the value usable through an
    // inherited bound even if rustc does not export the named type.
    let inherent = owner_type.is_some_and(|ty| ty.is_local() && tcx.visibility(ty).is_public())
        && tcx
            .impl_of_assoc(id)
            .is_some_and(|imp| !tcx.impl_is_of_trait(imp))
        && tcx.visibility(id).is_public();
    let exposed_by = (public || inherent)
        .then(|| {
            owner_type
                .filter(|p| p.is_local())
                .or_else(|| tcx.opt_parent(id))
        })
        .flatten()
        .filter(|p| p.is_local())
        .map(|p| p.index.as_u32());
    // Anonymous exports can be marked exported even when downstream
    // code cannot name them. Follow actual exports in the usage graph.
    if public
        && (tcx.effective_visibilities(()).is_directly_public(local)
            || rustc_hir::find_attr!(tcx, local, MacroExport { .. }))
    {
        roots.push("publishable-api");
    }
    let trait_member = tcx
        .opt_associated_item(id)
        .and_then(|a| a.trait_item_def_id())
        .map(symbol);
    // A derive can emit implementation-local helpers even on code paths that omit their use.
    let span = tcx.def_span(id);
    let derived_in = if !span.in_derive_expansion() {
        None
    } else if let Some(implementation) = tcx.impl_of_assoc(id)
        && tcx.impl_is_of_trait(implementation)
        && !tcx.impl_trait_id(implementation).is_local()
    {
        // Foreign trait members in a derive follow their actual receiver.
        owner_type.filter(|def| def.is_local())
    } else {
        tcx.opt_parent(id).filter(|&parent| {
            matches!(tcx.def_kind(parent), DefKind::AssocFn | DefKind::Fn)
                && tcx.def_span(parent).ctxt().outer_expn() == span.ctxt().outer_expn()
        })
    };
    // Whole items supplied by the caller can retain root spans. rustc
    // still records the expansion that created each definition.
    let node = tcx.local_def_id_to_hir_id(local);
    let written = !span.from_expansion() && !tcx.hir_span_with_body(node).from_expansion();
    let written_in = if written && (candidate || kind == DefKind::Mod) {
        written_parent(tcx, id)
            .zip(tcx.opt_item_name(id))
            .map(|(parent, name)| (parent.index.as_u32(), name.to_string()))
    } else {
        None
    };
    let mut generated_by = Vec::new();
    let mut id = tcx.expn_that_defined(id);
    while id != rustc_span::ExpnId::root() {
        let expansion = id.expn_data();
        if let Some(issuer) = expansion.macro_def_id {
            generated_by.push(symbol(issuer));
            route(id);
        }
        id = expansion.parent;
    }
    Some(Declaration {
        written_in,
        written_macro: written && matches!(kind, DefKind::Macro(..)),
        generated_by,
        candidate,
        derived_in: derived_in.map(|parent| parent.index.as_u32()),
        roots,
        trait_member,
        owner_type: owner_type.map(symbol),
        exposed_by,
    })
}
