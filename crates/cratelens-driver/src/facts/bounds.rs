//! Collect resolved definitions once per public exposure. The outer
//! declaration supplies the positions, never the arity of a nested type.
use rustc_hir as hir;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{self, Ty, TyCtxt, Upcast};
use rustc_privacy::DefIdVisitor;
use rustc_span::Span;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

fn trait_target(tcx: TyCtxt<'_>, id: DefId) -> Option<DefId> {
    let lang = tcx.lang_items();
    let implicit = [
        lang.sized_trait(),
        lang.meta_sized_trait(),
        lang.pointee_sized_trait(),
    ];
    (!implicit.contains(&Some(id))).then_some(id)
}

// The lowered predicates include implicit sizing traits. Keep a
// positive written bound such as Send + Sized, but never infer one.
fn positive<'tcx>(
    bound: &'tcx hir::GenericBound<'tcx>,
) -> Option<(DefId, &'tcx hir::GenericArgs<'tcx>)> {
    if let hir::GenericBound::Trait(poly) = bound
        && poly.modifiers.polarity == hir::BoundPolarity::Positive
    {
        let tr = &poly.trait_ref;
        return Some((tr.trait_def_id()?, tr.path.segments.last()?.args()));
    }
    None
}

// impl Trait retains the written constraints even when the compiler
// adds identical predicates to other positions.
fn declared(bounds: hir::GenericBounds<'_>, symbols: &mut HashSet<DefId>) {
    for (id, args) in bounds.iter().filter_map(positive) {
        symbols.insert(id);
        for c in args.constraints {
            if let hir::AssocItemConstraintKind::Bound { bounds } = c.kind {
                declared(bounds, symbols);
            }
        }
    }
}

// rustc supplies the predicates on Self and its associated types.
// A supertrait can constrain Item without spelling it at the use.
fn clauses<'tcx>(
    tcx: TyCtxt<'tcx>,
    bounds: impl IntoIterator<Item = ty::Clause<'tcx>>,
    symbols: &mut HashSet<DefId>,
    pending: &mut Vec<Ty<'tcx>>,
) {
    let mut inspected = HashSet::new();
    let mut work: Vec<_> = ty::elaborate::elaborate(tcx, bounds).collect();
    while let Some(clause) = work.pop() {
        let subject = match clause.kind().skip_binder() {
            ty::ClauseKind::Trait(t) => {
                // A caller of `impl Parent` can rely on `type Entry: Into<T>`.
                // A trait object cannot use an item that requires Self: Sized.
                // Keep this distinction even within a single tuple position.
                let object = matches!(t.self_ty().kind(), ty::Dynamic(..));
                let id = t.trait_ref.def_id;
                symbols.extend(trait_target(tcx, id));
                if tcx.visibility(id).is_public() && inspected.insert((id, object)) {
                    for item in tcx.associated_items(id).in_definition_order() {
                        if item.is_type()
                            && !item.is_impl_trait_in_trait()
                            && !(object && tcx.generics_require_sized_self(item.def_id))
                        {
                            let bounds = tcx.explicit_item_bounds(item.def_id).skip_binder();
                            work.extend(ty::elaborate::elaborate(tcx, bounds.iter().map(|b| b.0)));
                        }
                    }
                }
                pending.extend(t.trait_ref.args.types().skip(1));
                t.trait_ref.self_ty()
            }
            ty::ClauseKind::Projection(p) => {
                pending.extend(p.projection_term.args.types().skip(1));
                pending.extend(p.term.as_type());
                p.projection_term.self_ty()
            }
            ty::ClauseKind::TypeOutlives(p) => p.0,
            _ => continue,
        };
        // Constraints like Item<T>: 'a also expose T.
        if let ty::Alias(.., projection) = *subject.kind()
            && matches!(projection.kind, ty::AliasTyKind::Projection { .. })
        {
            pending.extend(projection.args.types().skip(1));
        }
    }
}

// rustc walks nested arguments and trait-object projections, skipping
// shared subtrees. Opaque results expose bounds, never their concrete
// implementations or all the generics they happen to capture.
pub(super) fn signature_types<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> HashSet<DefId> {
    let mut symbols = HashSet::new();
    let mut pending = vec![ty];
    let mut expanded = HashSet::new();
    while let Some(current) = pending.pop() {
        let mut parts = current.walk();
        while let Some(arg) = parts.next() {
            let Some(part) = arg.as_type() else { continue };
            let target = match *part.kind() {
                ty::Adt(adt, _) => adt.did(),
                ty::Foreign(def) => def,
                ty::Dynamic(predicates, _) => {
                    symbols.extend(predicates.auto_traits());
                    let Some(reference) = predicates.principal() else {
                        continue;
                    };
                    let principal = reference.def_id();
                    if expanded.insert(principal) {
                        let root = reference.with_self_ty(tcx, part).upcast(tcx);
                        clauses(tcx, [root], &mut symbols, &mut pending);
                    }
                    principal
                }
                ty::Alias(.., alias) => {
                    let id = crate::compiler::alias_id(alias.kind);
                    let definition = match tcx.opt_rpitit_info(id) {
                        Some(ty::ImplTraitInTraitData::Trait { opaque_def_id, .. }) => {
                            opaque_def_id
                        }
                        _ if matches!(alias.kind, ty::AliasTyKind::Opaque { .. }) => id,
                        _ => {
                            symbols.insert(id);
                            continue;
                        }
                    };
                    parts.skip_current_subtree();
                    if !expanded.insert(definition) {
                        continue;
                    }
                    if let Some(local) = definition.as_local()
                        && let hir::Node::OpaqueTy(opaque) = tcx.hir_node_by_def_id(local)
                    {
                        declared(opaque.bounds, &mut symbols);
                    }
                    let bounds = tcx.explicit_item_bounds(definition).skip_binder();
                    clauses(tcx, bounds.iter().map(|b| b.0), &mut symbols, &mut pending);
                    continue;
                }
                _ => continue,
            };
            symbols.insert(target);
        }
    }
    symbols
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

pub(super) fn result_types<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> (HashSet<DefId>, bool) {
    let symbols = signature_types(tcx, ty);
    let restricted = symbols.iter().any(|&id| !tcx.visibility(id).is_public())
        && Privacy(tcx).visit(ty).is_break();
    (symbols, restricted)
}

// Do not use a flattened list of compiler clauses for written bounds.
// Repeated macro predicates can lower to a single clause. Conversely,
// one written associated constraint can produce multiple clauses.
fn arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: &hir::GenericArgs<'tcx>,
    symbols: &mut HashSet<DefId>,
) -> usize {
    let mut count = 0;
    for arg in args.args {
        if let hir::GenericArg::Type(ty) = arg {
            symbols.extend(signature_types(
                tcx,
                rustc_hir_analysis::lower_ty(tcx, ty.as_unambig_ty()),
            ));
            count += 1;
        }
    }
    count
}

fn collect<'tcx>(
    tcx: TyCtxt<'tcx>,
    bound: &'tcx hir::GenericBound<'tcx>,
    symbols: &mut HashSet<DefId>,
) {
    let Some((id, args)) = positive(bound) else {
        return;
    };
    symbols.insert(id);
    let supplied = arguments(tcx, args, symbols);
    // The supplied types already contribute their symbols. An omitted
    // default can contribute new ones, for example Wrapper in Wrapper<T>.
    let generics = tcx.generics_of(id);
    for param in generics
        .own_params
        .iter()
        .filter(|p| matches!(p.kind, ty::GenericParamDefKind::Type { .. }))
        .skip(supplied + usize::from(generics.has_self))
    {
        if let ty::GenericParamDefKind::Type {
            has_default: true, ..
        } = param.kind
        {
            symbols.extend(signature_types(
                tcx,
                tcx.type_of(param.def_id)
                    .instantiate_identity()
                    .skip_norm_wip(),
            ));
        }
    }
    let mut pending = Vec::new();
    let root = ty::TraitRef::identity(tcx, id).upcast(tcx);
    clauses(tcx, [root], symbols, &mut pending);
    for ty in pending {
        symbols.extend(signature_types(tcx, ty));
    }
    for c in args.constraints {
        arguments(tcx, c.gen_args, symbols);
        if let Some(ty) = c.ty() {
            symbols.extend(signature_types(tcx, rustc_hir_analysis::lower_ty(tcx, ty)));
        }
        if let hir::AssocItemConstraintKind::Bound { bounds } = c.kind {
            for nested in bounds {
                collect(tcx, nested, symbols);
            }
        }
    }
}

// Argument-position impl Trait is lowered to a synthetic parameter.
// Its bounds belong to the surrounding function input, even inside a tuple.
pub(super) fn input_types<'tcx>(
    tcx: TyCtxt<'tcx>,
    def: LocalDefId,
    input: Ty<'tcx>,
) -> HashSet<DefId> {
    let generics = tcx.generics_of(def);
    if !generics.has_impl_trait() {
        return signature_types(tcx, input);
    }
    let mut symbols = HashSet::new();
    let mut pending = vec![input];
    // Associated bounds can introduce their own generic parameters with
    // the same index. Match the full synthetic parameter from this function.
    let mut remaining: HashMap<_, _> = generics
        .own_params
        .iter()
        .filter(|p| p.kind.is_synthetic())
        .map(|p| (ty::ParamTy::for_def(p), p.def_id.expect_local()))
        .collect();
    #[cfg(not(rustc_100))]
    let predicates = tcx.explicit_predicates_of(def).predicates;
    #[cfg(rustc_100)]
    let predicates = tcx.explicit_clauses_of(def).clauses;
    while let Some(ty) = pending.pop() {
        symbols.extend(signature_types(tcx, ty));
        // Nested impl Trait introduces a second synthetic parameter.
        // Only follow parameters reached from this input's own bounds.
        for arg in ty.walk().filter_map(|a| a.as_type()) {
            let ty::Param(param) = arg.kind() else {
                continue;
            };
            let Some(local) = remaining.remove(param) else {
                continue;
            };
            if let Some(generics) = tcx.hir_get_generics(def) {
                for bound in generics.bounds_for_param(local) {
                    declared(bound.bounds, &mut symbols);
                }
            }
            let own = predicates.iter().filter_map(|&(clause, _)| {
                let mut subject = match clause.kind().skip_binder() {
                    ty::ClauseKind::Trait(t) => t.self_ty(),
                    ty::ClauseKind::Projection(p) => p.self_ty(),
                    ty::ClauseKind::TypeOutlives(p) => p.0,
                    _ => return None,
                };
                while let ty::Alias(.., alias) = *subject.kind()
                    && matches!(alias.kind, ty::AliasTyKind::Projection { .. })
                {
                    subject = alias.self_ty();
                }
                (subject == arg).then_some(clause)
            });
            clauses(tcx, own, &mut symbols, &mut pending);
        }
    }
    symbols
}

pub(super) fn written<'tcx>(
    tcx: TyCtxt<'tcx>,
    def: LocalDefId,
) -> Vec<(hir::HirId, Span, HashSet<DefId>)> {
    let mut result = Vec::new();
    let add = |bounds: hir::GenericBounds<'tcx>, result: &mut Vec<_>| {
        for b in bounds {
            let Some(tr) = b.trait_ref() else { continue };
            let mut symbols = HashSet::new();
            collect(tcx, b, &mut symbols);
            result.push((tr.hir_ref_id, b.span(), symbols));
        }
    };
    if let Some(generics) = tcx.hir_get_generics(def) {
        for p in generics.predicates {
            if let hir::WherePredicateKind::BoundPredicate(bound) = p.kind
                && bound.origin != hir::PredicateOrigin::ImplTrait
            {
                if bound.origin == hir::PredicateOrigin::WhereClause {
                    let ty = rustc_hir_analysis::lower_ty(tcx, bound.bounded_ty);
                    result.push((
                        bound.bounded_ty.hir_id,
                        bound.bounded_ty.span,
                        signature_types(tcx, ty),
                    ));
                }
                add(bound.bounds, &mut result);
            }
        }
    }
    let bounds = match tcx.hir_node_by_def_id(def) {
        hir::Node::Item(hir::Item {
            kind: hir::ItemKind::Trait { bounds, .. } | hir::ItemKind::TraitAlias(.., bounds),
            ..
        })
        | hir::Node::TraitItem(hir::TraitItem {
            kind: hir::TraitItemKind::Type(bounds, _),
            ..
        }) => *bounds,
        _ => &[],
    };
    add(bounds, &mut result);
    result
}
