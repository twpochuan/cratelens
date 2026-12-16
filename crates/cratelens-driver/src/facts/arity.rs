//! Recover written inputs when rustc has filled in trait defaults.
use rustc_hir as hir;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::DefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_middle::ty::{self, Ty, TyCtxt};
use std::collections::HashSet;

pub(super) fn arguments<'tcx>(
    args: &'tcx hir::GenericArgs<'tcx>,
) -> impl Iterator<Item = &'tcx hir::Ty<'tcx>> {
    args.args.iter().filter_map(|a| match a {
        hir::GenericArg::Type(ty) => Some(ty.as_unambig_ty()),
        _ => None,
    })
}

// Each position is a type parameter, with the definition of its
// default if present. Trait objects omit Self from their arguments.
pub(super) fn parameters(tcx: TyCtxt<'_>, id: DefId) -> impl Iterator<Item = Option<DefId>> {
    let generics = tcx.generics_of(id);
    generics
        .own_params
        .iter()
        .filter_map(|p| {
            if let ty::GenericParamDefKind::Type { has_default, .. } = p.kind {
                Some(has_default.then_some(p.def_id))
            } else {
                None
            }
        })
        .skip(usize::from(generics.has_self))
}

// rustc expands dyn Pair<T, U=T> before reporting its arguments. Only
// consult syntax for defaults that could change the count or its source.
struct Arity<'tcx> {
    tcx: TyCtxt<'tcx>,
    trait_id: DefId,
    visited: HashSet<DefId>,
    counts: HashSet<usize>,
    missing: bool,
}

impl Arity<'_> {
    fn source(&mut self, id: DefId) {
        if !self.visited.insert(id) {
            return;
        }
        if let Some(local) = id.as_local()
            && let Some(ty) = self.tcx.hir_node_by_def_id(local).ty()
        {
            intravisit::walk_unambig_ty(self, ty);
        } else {
            // A foreign Holder<T> carries the caller's T. Only an
            // object introduced by the alias or default lacks syntax.
            let resolved = self.tcx.type_of(id).instantiate_identity().skip_norm_wip();
            self.missing |= resolved.walk().filter_map(|arg| arg.as_type()).any(|t| {
                matches!(t.kind(), ty::Dynamic(bounds, _) if bounds.principal_def_id() == Some(self.trait_id))
            });
        }
    }
}

impl<'tcx> Visitor<'tcx> for Arity<'tcx> {
    fn visit_path(&mut self, path: &hir::Path<'tcx>, _: hir::HirId) {
        if let Res::SelfTyAlias { alias_to, .. } = path.res {
            self.source(alias_to);
        } else if let Res::Def(
            kind @ (DefKind::TyAlias
            | DefKind::Enum
            | DefKind::Union
            | DefKind::Struct
            | DefKind::Trait),
            def,
        ) = path.res
        {
            if kind == DefKind::TyAlias {
                self.source(def);
            }
            let supplied = arguments(path.segments.last().unwrap().args()).count();
            for default in parameters(self.tcx, def).skip(supplied).flatten() {
                self.source(default);
            }
        }
        intravisit::walk_path(self, path);
    }

    fn visit_ty(&mut self, ty: &'tcx hir::Ty<'tcx, hir::AmbigArg>) {
        if let hir::TyKind::TraitObject(bounds, _) = ty.kind {
            for b in bounds {
                let tr = &b.trait_ref;
                if tr.trait_def_id() == Some(self.trait_id) {
                    self.counts
                        .insert(arguments(tr.path.segments.last().unwrap().args()).count());
                }
            }
        }
        intravisit::walk_ty(self, ty);
    }
}

pub(super) fn written_count<'tcx>(
    tcx: TyCtxt<'tcx>,
    trait_id: DefId,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
) -> Option<usize> {
    let mut probe = Arity {
        tcx,
        trait_id,
        visited: HashSet::new(),
        counts: HashSet::new(),
        missing: false,
    };
    intravisit::walk_unambig_ty(&mut probe, syntax?);
    if probe.missing || probe.counts.len() != 1 {
        None
    } else {
        probe.counts.into_iter().next()
    }
}

// A primitive argument (e.g. T=u8 in U=Option<T>) introduces no
// further type references. Self is a placeholder for substitution only.
pub(super) fn adds_evidence(id: DefId, default: Ty<'_>, args: ty::GenericArgsRef<'_>) -> bool {
    default
        .walk()
        .filter_map(|a| a.as_type())
        .any(|t| match t.kind() {
            ty::Param(p) => p.index != 0 && !args.type_at(p.index as usize).is_primitive(),
            // A fixed local callback can carry distinct cfg positions
            // even when it never mentions a trait parameter.
            ty::FnPtr(sig, _) => {
                id.is_local() && sig.skip_binder().inputs().iter().copied().any(recordable)
            }
            _ => false,
        })
}

// Recover the arity at the declaration of the supertrait, not at the
// use of an associated item. No syntax is available for a foreign edge.
pub(super) fn inherited_count(tcx: TyCtxt<'_>, root: DefId, target: DefId) -> Option<usize> {
    let mut counts = HashSet::new();
    for id in ty::elaborate::supertrait_def_ids(tcx, root) {
        if id == target {
            continue;
        }
        let Some(local) = id.as_local() else {
            if ty::elaborate::supertrait_def_ids(tcx, id).any(|d| d == target) {
                return None;
            }
            continue;
        };
        let hir::ItemKind::Trait {
            bounds, generics, ..
        } = tcx.hir_expect_item(local).kind
        else {
            return None;
        };
        let predicates = generics.predicates.iter().filter_map(|p| match p.kind {
            hir::WherePredicateKind::BoundPredicate(b) if b.is_param_bound(id) => Some(b.bounds),
            _ => None,
        });
        for tr in bounds
            .iter()
            .chain(predicates.flatten())
            .filter_map(|b| b.trait_ref())
        {
            if tr.trait_def_id() == Some(target) {
                counts.insert(arguments(tr.path.segments.last()?.args()).count());
            }
        }
    }
    if counts.len() == 1 {
        counts.into_iter().next()
    } else {
        None
    }
}

// Leave Self and non-type parameters symbolic. Substitute earlier
// type arguments only when a bound omits a default.
pub(super) fn instantiated<'tcx>(
    tcx: TyCtxt<'tcx>,
    id: DefId,
    supplied: &[Ty<'tcx>],
) -> ty::GenericArgsRef<'tcx> {
    let mut types = supplied.iter();
    ty::GenericArgs::for_item(tcx, id, |param, prior| {
        if param.index != 0
            && let ty::GenericParamDefKind::Type { has_default, .. } = param.kind
        {
            if let Some(ty) = types.next() {
                return (*ty).into();
            }
            if has_default {
                return tcx
                    .type_of(param.def_id)
                    .instantiate(tcx, prior)
                    .skip_norm_wip()
                    .into();
            }
        }
        tcx.mk_param_from_def(param)
    })
}

pub(super) fn signature(ty: Ty<'_>) -> bool {
    matches!(
        ty.kind(),
        ty::FnPtr(..)
            | ty::Dynamic(..)
            | ty::Alias(
                ..,
                ty::AliasTy {
                    kind: ty::AliasTyKind::Opaque { .. },
                    ..
                }
            )
    )
}

// A bare parameter, primitive, or reference to one cannot itself
// produce a public type finding, even in two different cfg branches.
pub(super) fn recordable(ty: Ty<'_>) -> bool {
    ty.walk().filter_map(|a| a.as_type()).any(|t| {
        matches!(
            t.kind(),
            ty::Adt(..) | ty::Foreign(..) | ty::Alias(..) | ty::Dynamic(..)
        )
    })
}

pub(super) fn indices(ty: Ty<'_>) -> impl Iterator<Item = u32> {
    ty.walk().filter_map(|a| match a.as_type()?.kind() {
        ty::Param(p) => Some(p.index),
        _ => None,
    })
}

// Follow parameter positions only through parents that contribute
// inputs to this object. A marker without a projection is not one.
pub(super) fn forwarded<'tcx>(
    tcx: TyCtxt<'tcx>,
    tr: ty::TraitRef<'tcx>,
    parents: &HashSet<DefId>,
) -> HashSet<u32> {
    if parents.is_empty() {
        return HashSet::new();
    }
    let root = ty::Binder::dummy(ty::TraitRef::identity(tcx, tr.def_id));
    ty::elaborate::supertraits(tcx, root)
        .filter(|p| parents.contains(&p.def_id()))
        .flat_map(|p| p.skip_binder().args.types().skip(1).flat_map(indices))
        .collect()
}
