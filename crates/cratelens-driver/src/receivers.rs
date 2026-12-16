//! Concrete types that can restrict access through a public value.
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, Ty, TyCtxt, TypeVisitableExt};
use rustc_privacy::DefIdVisitor;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

// A generic definition can be reached through a value without exposing
// the type name. Only compare concrete, lifetime-free arguments that rustc
// has already resolved. Everything else keeps all possible methods.
pub(crate) fn instance<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<u128> {
    let arguments = match *ty.kind() {
        ty::Adt(_, args) => args,
        ty::Dynamic(bounds, _) if bounds.len() == 1 => bounds.principal()?.skip_binder().args,
        _ => return None,
    };
    if arguments.is_empty()
        || !arguments
            .iter()
            .flat_map(|arg| arg.walk())
            .all(|part| match part.kind() {
                ty::GenericArgKind::Type(t) => matches!(
                    t.kind(),
                    ty::Adt(..)
                        | ty::Tuple(..)
                        | ty::Array(..)
                        | ty::Bool
                        | ty::Char
                        | ty::Int(_)
                        | ty::Uint(_)
                        | ty::Float(_)
                ),
                ty::GenericArgKind::Const(c) => matches!(c.kind(), ty::ConstKind::Value(..)),
                _ => false,
            })
    {
        return None;
    }
    Some(tcx.type_id_hash(ty).as_u128())
}

// An anonymous import exposes the instances implemented in linked crates.
// The trait declaration alone cannot see downstream implementations.
pub(crate) fn defaults<'tcx>(
    tcx: TyCtxt<'tcx>,
    tr: ty::TraitRef<'tcx>,
    mut add: impl FnMut(DefId, Option<u128>),
) {
    for param in &tcx.generics_of(tr.def_id).own_params {
        if !matches!(
            param.kind,
            ty::GenericParamDefKind::Type {
                has_default: true,
                ..
            }
        ) {
            continue;
        }
        let default = tcx
            .type_of(param.def_id)
            .instantiate_identity()
            .skip_norm_wip();
        let Some(target) = default.ty_adt_def() else {
            continue;
        };
        let actual = tr.args.type_at(param.index as usize);
        if actual.has_non_region_param() || actual.has_aliases() {
            add(param.def_id, None);
            continue;
        }
        for part in actual.walk().filter_map(|part| part.as_type()) {
            if part.ty_adt_def() == Some(target) {
                add(param.def_id, instance(tcx, part));
            }
        }
    }
}

// Projection lookup and insertion must agree when a callback binds a lifetime.
pub(crate) fn projection_key<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Ty<'tcx> {
    ty::fold_regions(tcx, ty, |_, _| tcx.lifetimes.re_erased)
}

// Values can carry objects in containers. Do not treat callback inputs,
// hidden representations or the arguments of a trait as delivered objects.
pub(crate) fn objects<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    mut projections: HashMap<Ty<'tcx>, Option<Ty<'tcx>>>,
) -> HashSet<DefId> {
    let mut objects = HashSet::new();
    let mut pending = vec![ty];
    while let Some(ty) = pending.pop() {
        let mut parts = ty.walk();
        while let Some(arg) = parts.next() {
            let Some(ty) = arg.as_type() else { continue };
            match ty.kind() {
                ty::Dynamic(bounds, _) => {
                    if let Some(principal) = bounds.principal() {
                        let root = principal.with_self_ty(tcx, ty);
                        objects.extend(ty::elaborate::supertraits(tcx, root).map(|tr| tr.def_id()));
                    }
                }
                ty::FnPtr(sig, _) => pending.push(sig.output().skip_binder()),
                ty::Alias(.., alias) => match alias.kind {
                    ty::AliasTyKind::Projection { def_id }
                        if !tcx.is_impl_trait_in_trait(def_id) =>
                    {
                        let key = projection_key(tcx, ty);
                        if let Some(Some(value)) = projections.remove(&key) {
                            pending.push(value);
                        }
                    }
                    ty::AliasTyKind::Opaque { def_id } | ty::AliasTyKind::Projection { def_id } => {
                        // Only a bound on Self can deliver a value. Never open the opaque body.
                        let lang = tcx.lang_items();
                        for bound in tcx
                            .explicit_item_self_bounds(def_id)
                            .iter_instantiated_copied(tcx, alias.args)
                        {
                            let clause = bound.skip_norm_wip().0;
                            if let Some(ty::ClauseKind::Projection(p)) =
                                clause.kind().no_bound_vars()
                                && p.self_ty() == ty
                                && (Some(p.def_id()) == lang.future_output()
                                    || (Some(p.trait_def_id(tcx)) == lang.iterator_trait()
                                        && tcx.item_name(p.def_id()) == rustc_span::sym::Item))
                            {
                                pending.extend(p.term.as_type());
                            }
                        }
                    }
                    _ => {}
                },
                ty::Adt(adt, _) if !adt.is_phantom_data() => continue,
                ty::Tuple(_) | ty::Ref(..) | ty::Array(..) | ty::Slice(..) => continue,
                _ => {}
            }
            parts.skip_current_subtree();
        }
    }
    objects
}

// Privacy depends on the result seen by rustc, not on every type a
// caller can learn from the supertraits of its public bounds.
struct Privacy<'tcx>(TyCtxt<'tcx>);

impl<'tcx> DefIdVisitor<'tcx> for Privacy<'tcx> {
    type Result = ControlFlow<()>;

    fn tcx(&self) -> TyCtxt<'tcx> {
        self.0
    }

    fn visit_def_id(&mut self, id: DefId, _: &str, _: &dyn std::fmt::Display) -> Self::Result {
        if self.0.visibility(id).is_public() {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    }
}

pub(crate) fn restricted<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    Privacy(tcx).visit(ty).is_break()
}
