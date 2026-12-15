use rustc_hir as hir;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{self, Ty, TyCtxt};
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
    Type(Ty<'tcx>),
}

// A bound can be lowered to several clauses, or rustc can collapse
// identical clauses from a repeated macro. Count the written inputs.
fn arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    args: &hir::GenericArgs<'tcx>,
) -> impl Iterator<Item = Ty<'tcx>> + use<'tcx> {
    args.args.iter().filter_map(move |a| match a {
        hir::GenericArg::Type(ty) => Some(rustc_hir_analysis::lower_ty(tcx, ty.as_unambig_ty())),
        _ => None,
    })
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
                out.push((b.span(), Bound::Type(rustc_hir_analysis::lower_ty(tcx, ty))));
            }
            continue;
        }
        let mut supplied = 1; // Self
        for ty in arguments(tcx, args) {
            out.push((b.span(), Bound::Type(ty)));
            supplied += 1;
        }
        // Keep implicit inputs symbolic. A default such as Wrap<Self>
        // exposes Wrap without repeating the written subject.
        for p in tcx
            .generics_of(id)
            .own_params
            .iter()
            .filter(|p| matches!(p.kind, ty::GenericParamDefKind::Type { .. }))
            .skip(supplied)
        {
            if let ty::GenericParamDefKind::Type {
                has_default: true, ..
            } = p.kind
            {
                let ty = tcx.type_of(p.def_id).instantiate_identity().skip_norm_wip();
                out.push((b.span(), Bound::Type(ty)));
            }
        }
        for c in args.constraints {
            for ty in arguments(tcx, c.gen_args) {
                out.push((c.span, Bound::Type(ty)));
            }
            // A supertrait can supply arguments absent from the named
            // bound. Use rustc's substitution with the original parameters.
            let parent = ty::Binder::dummy(ty::TraitRef::identity(tcx, id));
            if let Some(base) = ty::elaborate::supertraits(tcx, parent).find(|base| {
                tcx.associated_items(base.def_id())
                    .find_by_ident_and_kind(tcx, c.ident, ty::AssocTag::Type, base.def_id())
                    .is_some()
            }) {
                for ty in base.skip_binder().args.types().skip(1) {
                    out.push((c.span, Bound::Type(ty)));
                }
            }
            if let Some(ty) = c.ty() {
                out.push((c.span, Bound::Type(rustc_hir_analysis::lower_ty(tcx, ty))));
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
                result.push((ty.span, Bound::Type(rustc_hir_analysis::lower_ty(tcx, ty))));
            }
        }
        for p in generics.predicates {
            if let hir::WherePredicateKind::BoundPredicate(bound) = p.kind {
                if bound.origin == hir::PredicateOrigin::WhereClause {
                    let ty = rustc_hir_analysis::lower_ty(tcx, bound.bounded_ty);
                    result.push((bound.bounded_ty.span, Bound::Type(ty)));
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

// For an associated constraint such as Pick<Input>: Clone + Default,
// rustc repeats the projected type in both clauses. Only its written
// constraint introduces the inputs. A projection equality does too.
fn projection<'tcx>(clause: ty::Clause<'tcx>) -> Option<ty::AliasTy<'tcx>> {
    let subject = match clause.kind().skip_binder() {
        ty::ClauseKind::Trait(t) => t.trait_ref.self_ty(),
        ty::ClauseKind::TypeOutlives(p) => p.0,
        _ => return None,
    };
    match *subject.kind() {
        ty::Alias(.., alias) if matches!(alias.kind, ty::AliasTyKind::Projection { .. }) => {
            Some(alias)
        }
        _ => None,
    }
}

// Follow the bounds visible to a caller of an async or impl Trait
// function. The hidden concrete type and the body are not public API.
pub(super) fn signature_types<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> HashSet<DefId> {
    let mut pending = vec![ty];
    let mut symbols = HashSet::new();
    let mut opaque = HashSet::new();
    while let Some(current) = pending.pop() {
        for part in current.walk().filter_map(|arg| arg.as_type()) {
            let target = match part.kind() {
                ty::Adt(adt, _) => adt.did(),
                ty::Dynamic(predicates, _) => {
                    let Some(principal) = predicates.principal() else {
                        continue;
                    };
                    principal.def_id()
                }
                ty::Foreign(def) => *def,
                ty::Alias(.., alias) => {
                    let id = crate::compiler::alias_id(alias.kind);
                    let hidden = matches!(alias.kind, ty::AliasTyKind::Opaque { .. })
                        || (matches!(alias.kind, ty::AliasTyKind::Projection { .. })
                            && tcx.is_impl_trait_in_trait(id));
                    if !hidden {
                        symbols.insert(id);
                        continue;
                    }
                    if !opaque.insert(id) {
                        continue;
                    }
                    for (clause, _) in tcx.explicit_item_bounds(id).skip_binder() {
                        match clause.kind().skip_binder() {
                            ty::ClauseKind::Trait(t) => {
                                symbols.extend(trait_target(tcx, t.trait_ref.def_id));
                                pending.extend(t.trait_ref.args.types().skip(1));
                            }
                            ty::ClauseKind::Projection(p) => {
                                pending.extend(p.projection_term.args.types().skip(1));
                                pending.extend(p.term.as_type());
                            }
                            _ => {}
                        }
                        if let Some(alias) = projection(*clause) {
                            pending.extend(alias.args.types().skip(1));
                        }
                    }
                    continue;
                }
                _ => continue,
            };
            symbols.insert(target);
        }
    }
    symbols
}
