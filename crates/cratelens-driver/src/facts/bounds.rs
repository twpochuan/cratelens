//! Collect resolved definitions once per public exposure. The outer
//! declaration supplies the positions, never the arity of a nested type.
use rustc_hir as hir;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{self, Ty, TyCtxt, TypeVisitableExt, Upcast};
use rustc_span::Span;
use std::collections::{HashMap, HashSet};

// Multiple instances can expose different methods at the same position.
// The map keys alone determine the forbidden type count.
pub(super) struct Exposures<'tcx> {
    owner: DefId,
    pub definitions: HashMap<DefId, Vec<Ty<'tcx>>>,
    pub unresolved: HashSet<DefId>,
    // A direct leak remains reportable even without a callable path through it.
    pub restricted: bool,
    pub returned_objects: HashSet<DefId>,
}

impl Exposures<'_> {
    fn new(owner: DefId) -> Self {
        Self {
            owner,
            definitions: HashMap::new(),
            unresolved: HashSet::new(),
            restricted: false,
            returned_objects: HashSet::new(),
        }
    }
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
fn declared(bounds: hir::GenericBounds<'_>, symbols: &mut Exposures<'_>) {
    for (id, args) in bounds.iter().filter_map(positive) {
        symbols.definitions.entry(id).or_default();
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
    symbols: &mut Exposures<'tcx>,
    pending: &mut Vec<Ty<'tcx>>,
) {
    // rustc deduplicates each finite batch. Keep all its instantiations
    // but do not reopen the same associated bound with growing arguments.
    let mut inspected = HashMap::new();
    let mut next = 0usize;
    let mut work: Vec<_> = ty::elaborate::elaborate(tcx, bounds)
        .map(|c| (c, None, 0))
        .collect();
    while let Some((clause, owner, batch)) = work.pop() {
        let subject = match clause.kind().skip_binder() {
            ty::ClauseKind::Trait(t) => {
                // A caller of `impl Parent` can rely on `type Entry: Into<T>`.
                // A trait object cannot use an item that requires Self: Sized.
                // Keep this distinction even within a single tuple position.
                let object = matches!(t.self_ty().kind(), ty::Dynamic(..));
                let id = t.trait_ref.def_id;
                if let Some(id) = crate::compiler::trait_target(tcx, id) {
                    symbols.definitions.entry(id).or_default();
                }
                if tcx.visibility(id).is_public()
                    && *inspected.entry((owner, id, object)).or_insert(batch) == batch
                {
                    for item in tcx.associated_items(id).in_definition_order() {
                        if item.is_type()
                            && !item.is_impl_trait_in_trait()
                            && !(object && tcx.generics_require_sized_self(item.def_id))
                        {
                            let args = if tcx.generics_of(item.def_id).own_params.is_empty()
                                && !t.trait_ref.has_escaping_bound_vars()
                            {
                                t.trait_ref.args
                            } else {
                                ty::GenericArgs::identity_for_item(tcx, item.def_id)
                            };
                            let bounds = tcx
                                .explicit_item_bounds(item.def_id)
                                .iter_instantiated_copied(tcx, args)
                                .map(|b| b.skip_norm_wip().0);
                            next += 1;
                            let nested = ty::elaborate::elaborate(tcx, bounds);
                            work.extend(nested.map(|c| (c, Some(item.def_id), next)));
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
pub(super) fn signature_types<'tcx>(
    tcx: TyCtxt<'tcx>,
    owner: DefId,
    ty: Ty<'tcx>,
) -> Exposures<'tcx> {
    let mut symbols = Exposures::new(owner);
    gather(tcx, ty, &mut symbols);
    symbols
}

pub(super) fn result_types<'tcx>(tcx: TyCtxt<'tcx>, owner: DefId, ty: Ty<'tcx>) -> Exposures<'tcx> {
    let mut symbols = Exposures::new(owner);
    let projections = gather(tcx, ty, &mut symbols);
    symbols.returned_objects = crate::receivers::objects(tcx, ty, projections);
    symbols.restricted = symbols
        .definitions
        .keys()
        .any(|&id| !tcx.visibility(id).is_public())
        && crate::receivers::restricted(tcx, ty);
    symbols
}

fn gather<'tcx>(
    tcx: TyCtxt<'tcx>,
    ty: Ty<'tcx>,
    symbols: &mut Exposures<'tcx>,
) -> HashMap<Ty<'tcx>, Option<Ty<'tcx>>> {
    let mut pending = vec![ty];
    let mut expanded = HashSet::new();
    let mut objects = HashSet::new();
    let mut projections = HashMap::new();
    while let Some(current) = pending.pop() {
        let mut parts = current.walk();
        while let Some(arg) = parts.next() {
            let Some(part) = arg.as_type() else { continue };
            let target = match *part.kind() {
                ty::Adt(adt, _) => {
                    symbols.definitions.entry(adt.did()).or_default().push(part);
                    continue;
                }
                ty::Foreign(def) => def,
                ty::Dynamic(predicates, _) => {
                    for id in predicates.auto_traits() {
                        symbols.definitions.entry(id).or_default();
                    }
                    let Some(reference) = predicates.principal() else {
                        continue;
                    };
                    let principal = reference.def_id();
                    if objects.insert(part) {
                        let root = reference.with_self_ty(tcx, part).upcast(tcx);
                        clauses(tcx, [root], symbols, &mut pending);
                    }
                    symbols.definitions.entry(principal).or_default().push(part);
                    continue;
                }
                ty::Alias(.., alias) => {
                    let id = crate::compiler::alias_id(alias.kind);
                    let definition = match tcx.opt_rpitit_info(id) {
                        Some(ty::ImplTraitInTraitData::Trait { opaque_def_id, .. }) => {
                            opaque_def_id
                        }
                        _ if matches!(alias.kind, ty::AliasTyKind::Opaque { .. }) => id,
                        _ => {
                            symbols.definitions.entry(id).or_default();
                            // A concrete projection can expose the implementation's
                            // associated value. Preserve opaque representation privacy.
                            let part = crate::receivers::projection_key(tcx, part);
                            if matches!(alias.kind, ty::AliasTyKind::Projection { .. })
                                && !part.has_non_region_param()
                                && !part.has_non_region_infer()
                                && !part.has_placeholders()
                                && !part.has_escaping_bound_vars()
                                && !part.references_error()
                                && !part.has_opaque_types()
                                && let std::collections::hash_map::Entry::Vacant(slot) =
                                    projections.entry(part)
                            {
                                let env = ty::TypingEnv::non_body_analysis(tcx, symbols.owner);
                                match tcx.try_normalize_erasing_regions(
                                    env,
                                    ty::Unnormalized::new_wip(part),
                                ) {
                                    Ok(value) if value != tcx.erase_and_anonymize_regions(part) => {
                                        slot.insert(Some(value));
                                        pending.push(value)
                                    }
                                    _ => {
                                        slot.insert(None);
                                        symbols.unresolved.insert(id);
                                    }
                                }
                            }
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
                        declared(opaque.bounds, symbols);
                    }
                    let bounds = tcx.explicit_item_bounds(definition).skip_binder();
                    clauses(tcx, bounds.iter().map(|b| b.0), symbols, &mut pending);
                    continue;
                }
                _ => continue,
            };
            symbols.definitions.entry(target).or_default();
        }
    }
    projections
}

// Do not use a flattened list of compiler clauses for written bounds.
// Repeated macro predicates can lower to a single clause. Conversely,
// one written associated constraint can produce multiple clauses.
fn arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: &hir::GenericArgs<'tcx>,
    symbols: &mut Exposures<'tcx>,
) -> usize {
    let mut count = 0;
    for arg in args.args {
        if let hir::GenericArg::Type(ty) = arg {
            let ty = rustc_hir_analysis::lower_ty(tcx, ty.as_unambig_ty());
            gather(tcx, ty, symbols);
            count += 1;
        }
    }
    count
}

fn collect<'tcx>(
    tcx: TyCtxt<'tcx>,
    bound: &'tcx hir::GenericBound<'tcx>,
    symbols: &mut Exposures<'tcx>,
) {
    let Some((id, args)) = positive(bound) else {
        return;
    };
    symbols.definitions.entry(id).or_default();
    let root = crate::compiler::written_clause(tcx, symbols.owner, id, bound.span())
        .unwrap_or_else(|| {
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
                    gather(
                        tcx,
                        tcx.type_of(param.def_id)
                            .instantiate_identity()
                            .skip_norm_wip(),
                        symbols,
                    );
                }
            }
            ty::TraitRef::identity(tcx, id).upcast(tcx)
        });
    let mut pending = Vec::new();
    clauses(tcx, [root], symbols, &mut pending);
    for ty in pending {
        gather(tcx, ty, symbols);
    }
    for c in args.constraints {
        arguments(tcx, c.gen_args, symbols);
        if let Some(ty) = c.ty() {
            gather(tcx, rustc_hir_analysis::lower_ty(tcx, ty), symbols);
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
) -> Exposures<'tcx> {
    let generics = tcx.generics_of(def);
    if !generics.has_impl_trait() {
        return signature_types(tcx, def.to_def_id(), input);
    }
    let mut symbols = Exposures::new(def.to_def_id());
    let mut pending = vec![input];
    // Associated bounds can introduce their own generic parameters with
    // the same index. Match the full synthetic parameter from this function.
    let mut remaining: HashMap<_, _> = generics
        .own_params
        .iter()
        .filter(|p| p.kind.is_synthetic())
        .map(|p| (ty::ParamTy::for_def(p), p.def_id.expect_local()))
        .collect();
    let predicates = tcx.explicit_clauses_of(def).clauses;
    while let Some(ty) = pending.pop() {
        gather(tcx, ty, &mut symbols);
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
                    if input.peel_refs() == arg {
                        symbols.restricted |= bound
                            .bounds
                            .iter()
                            .filter_map(positive)
                            .any(|(id, _)| !tcx.visibility(id).is_public());
                    }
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
) -> Vec<((hir::HirId, Span), Exposures<'tcx>, bool)> {
    let mut result = Vec::new();
    let add = |bounds: hir::GenericBounds<'tcx>, inherited: bool, result: &mut Vec<_>| {
        for b in bounds {
            let Some(tr) = b.trait_ref() else { continue };
            let mut symbols = Exposures::new(def.to_def_id());
            collect(tcx, b, &mut symbols);
            symbols.restricted = !inherited
                && tr
                    .trait_def_id()
                    .is_some_and(|id| !tcx.visibility(id).is_public());
            result.push(((tr.hir_ref_id, b.span()), symbols, inherited));
        }
    };
    if let Some(generics) = tcx.hir_get_generics(def) {
        for p in generics.predicates {
            if let hir::WherePredicateKind::BoundPredicate(bound) = p.kind
                && bound.origin != hir::PredicateOrigin::ImplTrait
            {
                let ty = rustc_hir_analysis::lower_ty(tcx, bound.bounded_ty);
                if bound.origin == hir::PredicateOrigin::WhereClause {
                    result.push((
                        (bound.bounded_ty.hir_id, bound.bounded_ty.span),
                        signature_types(tcx, def.to_def_id(), ty),
                        false,
                    ));
                }
                // A public trait can expose a private supertrait's associated
                // types. This does not apply to arbitrary generic arguments.
                let inherited = tcx.def_kind(def) == hir::def::DefKind::Trait
                    && match ty.kind() {
                        ty::Param(p) => p.index == 0,
                        ty::Alias(.., a)
                            if matches!(a.kind, ty::AliasTyKind::Projection { .. }) =>
                        {
                            matches!(a.args.type_at(0).kind(), ty::Param(p) if p.index == 0)
                        }
                        _ => false,
                    };
                add(bound.bounds, inherited, &mut result);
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
    add(bounds, true, &mut result);
    result
}
