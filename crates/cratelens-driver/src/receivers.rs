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

// A callable may lend its output for the lifetime of an input. Erase
// only this projection's bound regions, preserving nested binders.
fn output<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>, clause: ty::Clause<'tcx>) -> Option<Ty<'tcx>> {
    let projection = clause.as_projection_clause()?;
    if projection.skip_binder().self_ty() != ty
        || !projection
            .bound_vars()
            .iter()
            .all(|v| matches!(v, ty::BoundVariableKind::Region(_)))
    {
        return None;
    }
    let lang = tcx.lang_items();
    let item = projection.item_def_id();
    if Some(item) == lang.future_output()
        || Some(item) == lang.fn_once_output()
        || (Some(projection.trait_def_id(tcx)) == lang.iterator_trait()
            && tcx.item_name(item) == rustc_span::sym::Item)
    {
        return tcx
            .instantiate_bound_regions_with_erased(projection.term())
            .as_type();
    }
    None
}

// Follow delivered values, skipping callback inputs and trait arguments.
// An opaque receiver can also expose methods requiring Self: Sized.
// Keep that route if the same result contains a trait object too.
pub(crate) fn returned<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    projections: HashMap<Ty<'tcx>, Option<Ty<'tcx>>>,
) -> HashMap<DefId, &'static str> {
    let mut receivers = HashMap::new();
    let mut pending = vec![(ty, true)];
    let mut outputs = HashSet::new();
    while let Some((root, delivered)) = pending.pop() {
        // Type arguments can suggest a route but do not prove the container
        // delivers its contents. A direct return or field is stronger evidence.
        let head = root.peel_refs();
        if delivered && let Some(adt) = head.ty_adt_def() {
            receivers.insert(adt.did(), "concrete");
        }
        let mut parts = root.walk();
        while let Some(arg) = parts.next() {
            let Some(ty) = arg.as_type() else { continue };
            let direct = delivered && ty == head;
            let mut visit = |clause: ty::Clause<'tcx>| {
                if let Some(bound) = clause.as_trait_clause()
                    && bound.polarity() == ty::ClausePolarity::Positive
                    && bound.self_ty().no_bound_vars() == Some(ty)
                {
                    if matches!(ty.kind(), ty::Dynamic(..)) {
                        receivers.entry(bound.def_id()).or_insert("dyn");
                    } else {
                        receivers.insert(bound.def_id(), "opaque");
                    }
                } else if let Some(value) = output(tcx, ty, clause)
                    && outputs.insert((value, direct))
                {
                    // A supertrait can return Self, for example Iterator<Item = Self>.
                    pending.push((value, direct));
                }
            };
            match ty.kind() {
                ty::Dynamic(bounds, _) => {
                    let clauses = bounds
                        .without_auto_traits()
                        .map(|p| p.with_self_ty(tcx, ty));
                    ty::elaborate::elaborate(tcx, clauses)
                        .filter_only_self()
                        .for_each(visit);
                }
                ty::FnPtr(sig, _) => pending.push((sig.output().skip_binder(), direct)),
                ty::Alias(.., alias) => match alias.kind {
                    ty::AliasTyKind::Projection { def_id }
                        if !tcx.is_impl_trait_in_trait(def_id) =>
                    {
                        let key = projection_key(tcx, ty);
                        if let Some(&Some(value)) = projections.get(&key)
                            && outputs.insert((value, direct))
                        {
                            pending.push((value, direct));
                        }
                    }
                    ty::AliasTyKind::Opaque { def_id } | ty::AliasTyKind::Projection { def_id } => {
                        // rustc includes inherited outputs without opening the opaque body.
                        for bound in tcx
                            .item_self_bounds(def_id)
                            .iter_instantiated(tcx, alias.args)
                        {
                            visit(bound.skip_norm_wip());
                        }
                    }
                    _ => {}
                },
                ty::Adt(adt, _) if !adt.is_phantom_data() => {
                    receivers.entry(adt.did()).or_insert("contained");
                    continue;
                }
                ty::Tuple(_) | ty::Ref(..) | ty::Array(..) | ty::Slice(..) => continue,
                _ => {}
            }
            parts.skip_current_subtree();
        }
    }
    receivers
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
