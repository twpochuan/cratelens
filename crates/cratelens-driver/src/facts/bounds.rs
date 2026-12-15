use super::type_arguments::{Input, arguments, parameters, trait_arguments};
use rustc_hir as hir;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{self, TyCtxt, Upcast};
use rustc_span::Span;
use std::collections::HashSet;

fn trait_target(tcx: TyCtxt<'_>, id: DefId) -> Option<DefId> {
    let lang = tcx.lang_items();
    let implicit = [
        lang.sized_trait(),
        lang.meta_sized_trait(),
        lang.pointee_sized_trait(),
    ];
    (!implicit.contains(&Some(id))).then_some(id)
}

pub(super) enum Bound<'tcx> {
    Trait(DefId),
    Type(Input<'tcx>),
}

// A bound can be lowered to several clauses, or rustc can collapse
// identical clauses from a repeated macro. Count the written inputs.
fn lowered<'tcx>(tcx: TyCtxt<'tcx>, ty: &'tcx hir::Ty<'tcx>) -> Bound<'tcx> {
    Bound::Type(Input::new(rustc_hir_analysis::lower_ty(tcx, ty), Some(ty)))
}

// Supertraits can supply arguments absent from the named bound. Use
// rustc's substitution with symbolic inputs to avoid recounting them.
fn inherited_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    id: DefId,
    declares: impl Fn(DefId) -> bool,
) -> impl Iterator<Item = Input<'tcx>> {
    let parent = ty::Binder::dummy(ty::TraitRef::identity(tcx, id));
    ty::elaborate::supertraits(tcx, parent)
        // rustc visits each distinct trait reference once, including two
        // instantiations of the same parent and a shared diamond ancestor.
        .filter(move |base| base.def_id() != id && declares(base.def_id()))
        .flat_map(move |base| trait_arguments(tcx, id, base.skip_binder(), None))
}

fn collect<'tcx>(
    tcx: TyCtxt<'tcx>,
    bounds: hir::GenericBounds<'tcx>,
    out: &mut Vec<(Span, Bound<'tcx>)>,
) {
    for b in bounds {
        let Some(tr) = b.trait_ref() else { continue };
        let Some(id) = tr.trait_def_id() else {
            continue;
        };
        if let Some(target) = trait_target(tcx, id) {
            out.push((b.span(), Bound::Trait(target)));
        }
        let args = tr.path.segments.last().unwrap().args();
        if let Some((inputs, output)) = args.paren_sugar_inputs_output() {
            // Fn(A, B) stores both written arguments in a single tuple.
            for ty in inputs.iter().chain([output]) {
                out.push((b.span(), lowered(tcx, ty)));
            }
            continue;
        }
        let mut supplied = 0;
        for ty in arguments(args) {
            out.push((b.span(), lowered(tcx, ty)));
            supplied += 1;
        }
        // Keep implicit inputs symbolic. A default such as Wrap<Self>
        // exposes Wrap without repeating the written subject.
        for def in parameters(tcx, id).skip(supplied).flatten() {
            let ty = tcx.type_of(def).instantiate_identity().skip_norm_wip();
            let syntax = def
                .as_local()
                .and_then(|local| tcx.hir_node_by_def_id(local).ty());
            out.push((b.span(), Bound::Type(Input::new(ty, syntax))));
        }
        // Associated items on the same bound share their parent inputs.
        if !args.constraints.is_empty() {
            for input in inherited_arguments(tcx, id, |base| {
                args.constraints.iter().any(|c| {
                    tcx.associated_items(base)
                        .find_by_ident_and_kind(tcx, c.ident, ty::AssocTag::Type, base)
                        .is_some()
                })
            }) {
                out.push((b.span(), Bound::Type(input)));
            }
        }
        for c in args.constraints {
            for ty in arguments(c.gen_args) {
                out.push((c.span, lowered(tcx, ty)));
            }
            if let Some(ty) = c.ty() {
                out.push((c.span, lowered(tcx, ty)));
            }
            if let hir::AssocItemConstraintKind::Bound { bounds } = c.kind {
                collect(tcx, bounds, out);
            }
        }
    }
}

pub(super) fn written<'tcx>(tcx: TyCtxt<'tcx>, def: LocalDefId) -> Vec<(Span, Bound<'tcx>)> {
    let mut result = Vec::new();
    if let Some(generics) = tcx.hir_get_generics(def) {
        for param in generics.params {
            if let hir::GenericParamKind::Type {
                default: Some(ty), ..
            } = param.kind
            {
                result.push((ty.span, lowered(tcx, ty)));
            }
        }
        for p in generics.predicates {
            if let hir::WherePredicateKind::BoundPredicate(bound) = p.kind {
                if bound.origin == hir::PredicateOrigin::WhereClause {
                    result.push((bound.bounded_ty.span, lowered(tcx, bound.bounded_ty)));
                }
                collect(tcx, bound.bounds, &mut result);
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
    collect(tcx, bounds, &mut result);
    result
}

fn opaque_bounds(tcx: TyCtxt<'_>, id: DefId) -> Vec<(Span, Bound<'_>)> {
    let mut bounds = Vec::new();
    if let Some(local) = id.as_local() {
        collect(tcx, tcx.hir_expect_opaque_ty(local).bounds, &mut bounds);
    } else {
        // Foreign metadata can still prove individual uses. It cannot
        // distinguish repeated predicates coalesced by the compiler.
        for &(clause, span) in tcx.explicit_item_bounds(id).skip_binder() {
            match clause.kind().skip_binder() {
                ty::ClauseKind::Trait(t) => {
                    if let Some(id) = trait_target(tcx, t.trait_ref.def_id) {
                        bounds.push((span, Bound::Trait(id)));
                    }
                    for ty in t.trait_ref.args.types().skip(1) {
                        bounds.push((span, Bound::Type(Input::new(ty, None))));
                    }
                }
                ty::ClauseKind::Projection(p) => {
                    if let Some(ty) = p.term.as_type() {
                        bounds.push((span, Bound::Type(Input::new(ty, None))));
                    }
                }
                _ => {}
            }
        }
    }
    bounds
}

// dyn Child can inherit a fixed Parent::Item without writing it.
// An inherited item alone is not proof: callers can specify its value,
// and Fn's written result belongs to FnOnce.
fn implied(tcx: TyCtxt<'_>, principal: DefId, item: DefId) -> bool {
    let root: ty::Clause<'_> = ty::TraitRef::identity(tcx, principal).upcast(tcx);
    ty::elaborate::elaborate(tcx, [root])
        .filter_only_self()
        .any(|clause| matches!(clause.kind().skip_binder(), ty::ClauseKind::Projection(p) if p.def_id() == item))
}

// Each callback parameter and result is a separate exposure. A nested
// type repeated inside one of those parameters still has only one site.
pub(super) fn signature_types<'tcx>(
    tcx: TyCtxt<'tcx>,
    input: Input<'tcx>,
    usage_only: bool,
    out: &mut Vec<DefId>,
) -> Result<(), &'static str> {
    let mut result = Vec::new();
    let mut status = Ok(());
    // A short chain of aliases like B = fn(A, A) can double the work
    // at each level. Charge each scheduled input, including primitives.
    let mut remaining = 4096usize;
    let mut exact = true;
    let mut pending = vec![input];
    let mut opaque = HashSet::new();
    while let Some(input) = pending.pop() {
        exact &= input.exact;
        let syntax = input.syntax;
        let mut symbols = HashSet::new();
        let mut parts = input.ty.walk();
        while let Some(arg) = parts.next() {
            let Some(part) = arg.as_type() else { continue };
            let before = pending.len();
            let mut schedule = |input| -> Result<(), &'static str> {
                remaining = remaining.checked_sub(1)
                    .ok_or("public type expansion exceeded 4096 inputs and results. Simplify nested callback aliases")?;
                pending.push(input);
                Ok(())
            };
            let target = match *part.kind() {
                ty::Adt(adt, _) => adt.did(),
                ty::Foreign(def) => def,
                ty::FnPtr(sig, _) => {
                    parts.skip_current_subtree();
                    // A later sibling can have the same interned wrapper.
                    // Revisit it only after opening a new signature slot.
                    parts.visited.clear();
                    sig.skip_binder()
                        .inputs_and_output
                        .iter()
                        .try_for_each(|ty| schedule(Input::new(ty, syntax)))?;
                    continue;
                }
                ty::Dynamic(predicates, _) => {
                    parts.skip_current_subtree();
                    symbols.extend(predicates.auto_traits());
                    let Some(principal) = predicates.principal() else {
                        continue;
                    };
                    let tr = principal.skip_binder();
                    if tcx.fn_trait_kind_from_def_id(tr.def_id).is_some()
                        && let ty::Tuple(inputs) = tr.args.type_at(0).kind()
                    {
                        inputs
                            .iter()
                            .try_for_each(|ty| schedule(Input::new(ty, syntax)))?;
                    } else if usage_only {
                        // The reachability graph needs the resolved type set,
                        // independent of how many inputs were written.
                        tr.args
                            .types()
                            .try_for_each(|ty| schedule(Input::new(ty, syntax)))?;
                    } else {
                        let base = tr.with_self_ty(tcx, tcx.types.unit);
                        trait_arguments(tcx, tr.def_id, base, syntax)
                            .into_iter()
                            .try_for_each(&mut schedule)?;
                    }
                    let parents: HashSet<_> = predicates
                        .projection_bounds()
                        .map(|p| tcx.parent(p.skip_binder().def_id))
                        .filter(|&id| id != tr.def_id)
                        .collect();
                    if !parents.is_empty() {
                        inherited_arguments(tcx, tr.def_id, |base| parents.contains(&base))
                            .try_for_each(&mut schedule)?;
                    }
                    for p in predicates.projection_bounds() {
                        let p = p.skip_binder();
                        if let Some(ty) = p.term.as_type() {
                            let written = syntax.filter(|_| !implied(tcx, tr.def_id, p.def_id));
                            schedule(Input::new(ty, written))?;
                        }
                    }
                    if pending.len() > before {
                        parts.visited.clear();
                    }
                    tr.def_id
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
                    // Opaque bounds carry written inputs even if rustc
                    // has merged their predicates. Never walk the body.
                    parts.skip_current_subtree();
                    let first = opaque.insert(definition);
                    if !definition.is_local() {
                        if !first {
                            continue;
                        }
                        status =
                            Err("opaque bounds lack local syntax for exact public type counts");
                    }
                    for (_, bound) in opaque_bounds(tcx, definition) {
                        match bound {
                            Bound::Type(input) => schedule(input)?,
                            Bound::Trait(id) if first => result.push(id),
                            Bound::Trait(_) => {}
                        }
                    }
                    // The bound is written once. A repeated alias can
                    // expose its input and result positions more than once.
                    if pending.len() > before {
                        parts.visited.clear();
                    }
                    continue;
                }
                _ => continue,
            };
            symbols.insert(target);
        }
        result.extend(symbols);
    }
    *out = result;
    status?;
    if !exact && !usage_only {
        return Err(
            "cannot distinguish implicit trait object arguments or inherited defaults. Inspect aliases and inherited bounds. See cratelens help public_api_forbid",
        );
    }
    Ok(())
}
