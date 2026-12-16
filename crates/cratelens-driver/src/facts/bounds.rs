use super::arity::arguments;
use super::spelling::{Signatures, Spelling};
use super::type_arguments::{Input, bound_arguments, object_arguments};
use rustc_hir as hir;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{self, TyCtxt, Upcast};
use rustc_span::Span;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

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
        let mut supplied = Vec::new();
        for ty in arguments(args) {
            let value = rustc_hir_analysis::lower_ty(tcx, ty);
            out.push((b.span(), Bound::Type(Input::new(value, Some(ty)))));
            supplied.push(value);
        }
        // Multiple associated items on one bound share their parent inputs.
        let mut parents = HashSet::new();
        if !args.constraints.is_empty() {
            for base in ty::elaborate::supertrait_def_ids(tcx, id).filter(|&d| d != id) {
                if args.constraints.iter().any(|c| {
                    tcx.associated_items(base)
                        .find_by_ident_and_kind(tcx, c.ident, ty::AssocTag::Type, base)
                        .is_some()
                }) {
                    parents.insert(base);
                }
            }
        }
        for input in bound_arguments(tcx, id, &supplied, args, parents) {
            out.push((b.span(), Bound::Type(input)));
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
    positions: &std::collections::HashMap<Span, Vec<u64>>,
    out: &mut Vec<(DefId, u64)>,
    uses: &mut Vec<super::type_arguments::Use>,
) -> Result<(), &'static str> {
    let mut result = Vec::new();
    let mut status = Ok(());
    // A short chain of aliases like B = fn(A, A) can double the work
    // at each level. Charge each scheduled input, including primitives.
    let mut remaining = 4096usize;
    let mut source_budget = 4 * 4096 + 1;
    let mut exact = true;
    let site = input.spelling(tcx);
    let mut pending = vec![(input, 0, site)];
    let mut opaque = HashSet::new();
    while let Some((input, slot, spelling)) = pending.pop() {
        exact &= input.exact;
        let syntax = input.syntax;
        let mut symbols = HashSet::new();
        let mut params = HashSet::new();
        let mut parts = input.ty.walk();
        let mut signatures = None;
        let mut next = |principal| -> Result<Option<Spelling<'tcx>>, &'static str> {
            if signatures.is_none() {
                signatures = Some(Signatures::collect(
                    tcx,
                    spelling.clone(),
                    &mut source_budget,
                )?);
            }
            let sites = signatures.as_mut().unwrap();
            // The type walker may skip repeated marker objects.
            while let Some(site) = sites.pop() {
                if site.matches(principal) {
                    return Ok(Some(site));
                }
            }
            Ok(None)
        };
        while let Some(arg) = parts.next() {
            let Some(part) = arg.as_type() else { continue };
            let before = pending.len();
            let mut push = |input, position, ptr| -> Result<(), &'static str> {
                remaining = remaining.checked_sub(1)
                    .ok_or("public type expansion exceeded 4096 inputs and results. Simplify nested callback aliases")?;
                pending.push((input, position, ptr));
                Ok(())
            };
            let mut schedule = |input: Input<'tcx>| {
                let source = input.spelling(tcx);
                push(input, slot, source)
            };
            let target = match *part.kind() {
                ty::Param(_) if input.ordinary() => continue,
                ty::Param(p) => {
                    let (nested, extra) =
                        input.repeated(tcx, p.index, !params.insert(p.index), slot, uses);
                    if nested {
                        parts.visited.clear();
                    }
                    if let Some((extra, site)) = extra {
                        push(extra, slot, site)?;
                    }
                    continue;
                }
                ty::Adt(adt, _) => adt.did(),
                ty::Foreign(def) => def,
                ty::FnPtr(sig, _) => {
                    parts.skip_current_subtree();
                    if input.ordinary() {
                        continue;
                    }
                    // A later sibling can have the same interned wrapper.
                    // Revisit it only after opening a new signature slot.
                    parts.visited.clear();
                    let types = sig.skip_binder().inputs_and_output;
                    let site = next(None)?;
                    let written = site.as_ref().and_then(Spelling::pointer);
                    let spans = written.and_then(|(t, _)| positions.get(&t.span.with_parent(None)));
                    if spans.is_some_and(|spans| spans.len() + 1 != types.len()) {
                        status = Err(
                            "cannot match expanded function pointer parameters to the lowered signature",
                        );
                    }
                    for (i, ty) in types.iter().enumerate() {
                        let mut tag = slot;
                        let source = site.as_ref().and_then(|s| s.parameter(i));
                        if let Some(position) = spans.and_then(|v| v.get(i)) {
                            let mut hash = DefaultHasher::new();
                            (slot, position).hash(&mut hash);
                            tag = hash.finish();
                        }
                        push(input.nested(ty, syntax), tag, source)?;
                    }
                    continue;
                }
                ty::Dynamic(predicates, _) => {
                    parts.skip_current_subtree();
                    symbols.extend(predicates.auto_traits());
                    let Some(principal) = predicates.principal() else {
                        continue;
                    };
                    let tr = principal.skip_binder();
                    let site = next(Some(tr.def_id))?;
                    if input.ordinary() {
                        symbols.insert(tr.def_id);
                        continue;
                    }
                    // The outer argument can make two symbolic
                    // projections one and the same concrete instance.
                    let projections: Vec<_> = predicates
                        .projection_bounds()
                        .map(|p| (p, input.actual(tcx, p)))
                        .collect();
                    let explicit = site
                        .as_ref()
                        .map(|s| s.inputs(tcx, tr.def_id))
                        .unwrap_or_default();
                    let mut written = explicit.iter().cloned();
                    for arg in object_arguments(
                        tcx,
                        principal,
                        projections.iter().map(|&(_, p)| p),
                        &input,
                        &explicit,
                        site.as_ref().and_then(|s| s.written_count(tr.def_id)),
                    ) {
                        let site = written.next().or_else(|| {
                            arg.syntax
                                .filter(|t| Some(t.hir_id) != syntax.map(|s| s.hir_id))
                                .and_then(|_| arg.spelling(tcx))
                        });
                        push(arg, slot, site)?;
                    }
                    let mut results = HashSet::new();
                    for (p, _) in projections
                        .into_iter()
                        .filter(|(_, actual)| results.insert(*actual))
                    {
                        let p = p.skip_binder();
                        if let Some(ty) = p.term.as_type() {
                            let written = syntax.filter(|_| !implied(tcx, tr.def_id, p.def_id));
                            let source = site
                                .as_ref()
                                .and_then(|s| s.result(tcx, tr.def_id, p.def_id));
                            push(input.nested(ty, written), slot, source)?;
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
                    if input.ordinary() {
                        continue;
                    }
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
                            Bound::Trait(id) if first => result.push((id, slot)),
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
        if !input.nested_only {
            result.extend(symbols.into_iter().map(|id| (id, slot)));
        }
    }
    *out = result;
    status?;
    if !exact && !usage_only {
        return Err(
            "cannot distinguish implicit trait object arguments or overlapping inherited inputs. Inspect aliases, defaults and supertraits. See cratelens help public_api_forbid",
        );
    }
    Ok(())
}
