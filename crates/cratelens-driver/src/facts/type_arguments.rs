//! Recover written inputs when rustc has filled in trait object defaults.
use rustc_hir as hir;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::DefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_middle::ty::{self, Ty, TyCtxt, TypeVisitableExt};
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
// consult local syntax for defaults that could repeat a supplied input.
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

fn written_count<'tcx>(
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
fn adds_evidence(default: Ty<'_>, args: ty::GenericArgsRef<'_>) -> bool {
    default.has_non_region_param()
        && default.walk().filter_map(|a| a.as_type()).any(|t| {
            matches!(t.kind(), ty::Param(p) if p.index != 0 && !args.type_at(p.index as usize).is_primitive())
        })
}

pub(super) fn object_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    object: ty::ExistentialTraitRef<'tcx>,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
    status: &mut Result<(), &'static str>,
    mut schedule: impl FnMut(Ty<'tcx>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut supplied = None;
    for (i, (param, mut arg)) in parameters(tcx, object.def_id)
        .zip(object.args.types())
        .enumerate()
    {
        if let Some(id) = param {
            let default = tcx.type_of(id).instantiate_identity().skip_norm_wip();
            let args = object.with_self_ty(tcx, tcx.types.unit).args;
            if adds_evidence(default, args)
                && tcx.type_of(id).instantiate(tcx, args).skip_norm_wip() == arg
            {
                let count =
                    supplied.get_or_insert_with(|| written_count(tcx, object.def_id, syntax));
                if count.is_none() {
                    *status = Err(
                        "cannot distinguish implicit trait object arguments. Inspect aliases and inherited bounds. See cratelens help public_api_forbid",
                    );
                }
                // Without the written arity, retain the guaranteed
                // default symbols but never approve the partial count.
                if count.is_none_or(|n| i >= n) {
                    arg = default;
                }
            }
        }
        schedule(arg)?;
    }
    Ok(())
}
