use crate::receivers;
pub(crate) use crate::symbols::{FactoryTrait, construct_trait};
use crate::symbols::{api_kind, symbol};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LOCAL_CRATE};
use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
use rustc_middle::ty::fast_reject::DeepRejectCtxt;
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::kw;
use rustc_trait_selection::infer::TyCtxtInferExt;
use rustc_trait_selection::traits::{ImplSource, Obligation, ObligationCause, SelectionContext};
use serde::Serialize;
use std::collections::HashMap;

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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<Parent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub defaults: Vec<DefaultInstance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provided_methods: Vec<ProvidedMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_in: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked: Vec<String>,
    pub hidden: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub receivers: Vec<(String, u32, Option<u128>)>,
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

// A foreign trait can be implemented for a foreign receiver through
// a local input, as in Add<Key> for u8. Follow that type even when the
// API exposes it as a return value of a different crate.
fn local_input(ty: Ty<'_>) -> Option<Ty<'_>> {
    let ty = ty.peel_refs();
    let ty::Adt(adt, args) = ty.kind() else {
        return None;
    };
    if adt.did().is_local() {
        Some(ty)
    } else if adt.is_fundamental() {
        args.types().find_map(local_input)
    } else {
        None
    }
}

// A public subtrait can expose an implementation of an unnameable
// supertrait. Ask rustc about the actual, already checked child impl.
// A generic bound alone identifies the trait, not a particular impl.
#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Parent {
    child: (String, u32),
    member: (String, u32),
    proven: bool,
}

type DefaultInstance = ((String, u32), Option<u128>);

// A provided body needs an actual implementation that did not override it.
#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct ProvidedMethod {
    method: (String, u32),
    access: (String, u32),
    receiver: Option<DefaultInstance>,
    proven: bool,
}

fn implementations(
    tcx: TyCtxt<'_>,
    member: &impl Fn(DefId) -> bool,
    provided: &mut Vec<ProvidedMethod>,
) -> (Vec<Parent>, Vec<DefaultInstance>) {
    let mut defaults = Vec::new();
    let mut parents = HashMap::new();
    for (&child, impls) in tcx.all_local_trait_impls(()) {
        if !member(child) || !tcx.visibility(child).is_public() {
            continue;
        }
        for &id in impls {
            if tcx.impl_polarity(id) != ty::ImplPolarity::Positive {
                continue;
            }
            let tr = tcx
                .impl_trait_ref(id)
                .instantiate_identity()
                .skip_norm_wip();
            // The same entry must expose the receiver and the trait used for access.
            // A visible child can select a default on an unnamed parent trait.
            let mut inherit = |implementation: DefId, proven| {
                let owner = tcx.impl_trait_id(implementation);
                let mut methods = tcx.provided_trait_methods(owner).peekable();
                if methods.peek().is_none() {
                    return;
                }
                let overrides = tcx.impl_item_implementor_ids(implementation);
                let ty = tr.self_ty().peel_refs();
                let receiver = match ty.ty_adt_def() {
                    Some(adt) if member(adt.did()) => {
                        Some((symbol(tcx, adt.did()), receivers::instance(tcx, ty)))
                    }
                    // Exported implementations on primitives have no local type node.
                    _ => tcx
                        .effective_visibilities(())
                        .is_exported(id)
                        .then(|| (symbol(tcx, child), None)),
                };
                for method in methods.filter(|m| !overrides.contains_key(&m.def_id)) {
                    if tcx.generics_require_sized_self(method.def_id)
                        && tcx.impl_self_is_guaranteed_unsized(id.to_def_id())
                    {
                        continue;
                    }
                    provided.push(ProvidedMethod {
                        method: symbol(tcx, method.def_id),
                        access: symbol(tcx, child),
                        receiver: receiver.clone(),
                        proven,
                    });
                }
            };
            inherit(id.to_def_id(), true);
            receivers::defaults(tcx, tr, |param, instance| {
                defaults.push((symbol(tcx, param), instance))
            });
            for parent in ty::elaborate::supertraits(tcx, ty::Binder::dummy(tr)) {
                let def = parent.def_id();
                if def == child || !member(def) || !tcx.visibility(def).is_public() {
                    continue;
                }
                let env = ty::TypingEnv::non_body_analysis(tcx, id);
                let (cx, params) = tcx.infer_ctxt().build_with_typing_env(env);
                cx.enter_forall(parent, |bound| {
                    let goal = Obligation::new(tcx, ObligationCause::dummy(), params, bound);
                    if let Ok(Some(ImplSource::UserDefined(data))) =
                        SelectionContext::new(&cx).select(&goal)
                    {
                        inherit(data.impl_def_id, true);
                        parents.insert((child, data.impl_def_id), true);
                        return;
                    }
                    // An unresolved obligation may only exclude impossible
                    // impls. Matching inputs do not prove applicability.
                    for candidate in tcx.all_impls(def).filter(|&id| member(id)) {
                        let tr = tcx
                            .impl_trait_ref(candidate)
                            .instantiate_identity()
                            .skip_norm_wip();
                        if DeepRejectCtxt::relate_infer_infer(tcx)
                            .args_may_unify(bound.args, tr.args)
                        {
                            if tcx.impl_polarity(candidate) == ty::ImplPolarity::Positive {
                                inherit(candidate, false);
                            }
                            parents.entry((child, candidate)).or_insert(false);
                        }
                    }
                });
            }
        }
    }
    // The child impl can be in a third crate. Keep the proof in that unit.
    let mut edges = Vec::new();
    for ((child, implementation), proven) in parents {
        for item in tcx.associated_items(implementation).in_definition_order() {
            edges.push(Parent {
                child: symbol(tcx, child),
                member: symbol(tcx, item.def_id),
                proven,
            });
        }
    }
    provided.sort_unstable();
    provided.dedup();
    edges.sort_unstable();
    defaults.sort_unstable();
    defaults.dedup();
    (edges, defaults)
}

pub(crate) fn declaration<'tcx>(
    tcx: TyCtxt<'tcx>,
    id: DefId,
    member_unit: &impl Fn(DefId) -> bool,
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
    let symbol = |owner| symbol(tcx, owner);
    let receiver = tcx.impl_of_assoc(id).map(|implementation| {
        tcx.type_of(implementation)
            .instantiate_identity()
            .skip_norm_wip()
    });
    let owner_type = if let Some(ty) = receiver {
        match ty.kind() {
            ty::Dynamic(bounds, _) => bounds.principal().map(|bound| bound.def_id()),
            _ => ty.ty_adt_def().map(|adt| adt.did()),
        }
    } else {
        tcx.opt_parent(id).filter(|p| {
            matches!(
                tcx.def_kind(*p),
                DefKind::Enum | DefKind::Struct | DefKind::Union | DefKind::Trait
            )
        })
    };
    // Imports have separate resolved export edges, including glob leaves.
    let api = api_kind(tcx, local);
    let public = kind != DefKind::Use && api.is_some();
    let member = tcx
        .opt_associated_item(id)
        .and_then(|a| a.trait_item_def_id());
    let trait_member = member.map(symbol);
    let local_receiver = receiver.and_then(local_input);
    let input = local_receiver.or_else(|| {
        let member = member?;
        if member.is_local() {
            return None;
        }
        tcx.impl_opt_trait_ref(tcx.impl_of_assoc(id)?)?
            .instantiate_identity()
            .skip_norm_wip()
            .args
            .types()
            .skip(1)
            .find_map(local_input)
    });
    let exposed_by = public
        .then(|| {
            if let Some(adt) = input.and_then(|ty| ty.ty_adt_def()) {
                Some(adt.did())
            } else if let Some(item) = member {
                Some(if item.is_local() {
                    item
                } else {
                    LOCAL_CRATE.as_def_id()
                })
            } else if tcx.is_foreign_item(id) {
                Some(tcx.parent(tcx.parent(id)))
            } else {
                owner_type.or_else(|| tcx.opt_parent(id))
            }
        })
        .flatten()
        .filter(|p| p.is_local())
        .map(|p| p.index.as_u32());
    // A consumer may infer a public, unnameable trait input from
    // Default::default(). A restricted input cannot be used this way.
    let inferred_in = input
        .filter(|_| public && local_receiver.is_none())
        .filter(|ty| {
            ty.walk()
                .filter_map(|a| a.as_type()?.ty_adt_def())
                .all(|adt| tcx.visibility(adt.did()).is_public())
        })
        .map(|_| LOCAL_CRATE.as_def_id().index.as_u32());
    // The operator receiver can contain the accessible type inside
    // references, tuples or containers. Pair each nominal anchor with
    // its own specialization. Keep the usage owner separate.
    let anchor = |ty: Ty<'tcx>| {
        let (unit, index) = symbol(ty.ty_adt_def()?.did());
        Some((unit, index, receivers::instance(tcx, ty)))
    };
    let receivers = match receiver {
        Some(ty) if inferred_in.is_some() => {
            ty.walk().filter_map(|a| anchor(a.as_type()?)).collect()
        }
        Some(ty) if matches!(ty.kind(), ty::Dynamic(..)) && member.is_none() => owner_type
            .map(|owner| {
                let (unit, index) = symbol(owner);
                (unit, index, receivers::instance(tcx, ty))
            })
            .into_iter()
            .collect(),
        _ => local_receiver.and_then(anchor).into_iter().collect(),
    };
    let linked = if id == LOCAL_CRATE.as_def_id() {
        // Even a doc link or #[no_link] dependency can expose an
        // implementation to a downstream crate. Linkage is not visibility.
        tcx.crates(())
            .iter()
            .map(|&k| format!("{:?}", tcx.stable_crate_id(k)))
            .collect()
    } else {
        Vec::new()
    };
    // Anonymous exports can be marked exported even when downstream
    // code cannot name them. Follow actual exports in the usage graph.
    if public
        && (tcx.effective_visibilities(()).is_directly_public(local)
            || rustc_hir::find_attr!(tcx, local, MacroExport { .. }))
    {
        roots.push("publishable-api");
    }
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
    let mut provided_methods = Vec::new();
    let (parents, defaults) = if local.to_def_id().is_crate_root() {
        implementations(tcx, member_unit, &mut provided_methods)
    } else {
        Default::default()
    };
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
        parents,
        defaults,
        provided_methods,
        inferred_in,
        linked,
        hidden: api == Some("api_hidden"),
        receivers,
    })
}
