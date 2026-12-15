//! Recover written inputs when rustc has filled in trait defaults.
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

// Recover the arity at the declaration of the supertrait, not at the
// use of an associated item. No syntax is available for a foreign edge.
fn inherited_count(tcx: TyCtxt<'_>, root: DefId, target: DefId) -> Option<usize> {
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

pub(super) struct Input<'tcx> {
    pub ty: Ty<'tcx>,
    pub syntax: Option<&'tcx hir::Ty<'tcx>>,
    pub exact: bool,
    default_index: Option<u32>,
    forwarding: Option<usize>,
}

impl<'tcx> Input<'tcx> {
    pub fn new(ty: Ty<'tcx>, syntax: Option<&'tcx hir::Ty<'tcx>>) -> Self {
        Self {
            ty,
            syntax,
            exact: true,
            default_index: None,
            forwarding: None,
        }
    }

    pub fn nested(&self, ty: Ty<'tcx>, syntax: Option<&'tcx hir::Ty<'tcx>>) -> Self {
        Self {
            forwarding: self.forwarding,
            ..Self::new(ty, syntax)
        }
    }

    // One reference per parameter within this input. The first use
    // belongs to the principal. Later inputs expose that type again.
    pub fn repeated(&self, frames: &mut [Forwarding<'tcx>], index: u32) -> Option<Self> {
        let frame = &mut frames[self.forwarding?];
        if frame.seen.insert(index) {
            return None;
        }
        let ty = frame.args.type_at(index as usize);
        Some(Self {
            forwarding: frame.outer,
            ..Self::new(ty, frame.syntax)
        })
    }
}

pub(super) struct Forwarding<'tcx> {
    args: ty::GenericArgsRef<'tcx>,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
    outer: Option<usize>,
    seen: HashSet<u32>,
}

pub(super) fn trait_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    root: DefId,
    tr: ty::TraitRef<'tcx>,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
) -> Vec<Input<'tcx>> {
    // Fn, FnMut and FnOnce encode their parameter list in one tuple.
    // Unpack that list once for both direct and inherited callbacks.
    if tcx.fn_trait_kind_from_def_id(tr.def_id).is_some()
        && let ty::Tuple(inputs) = tr.args.type_at(1).kind()
    {
        return inputs.iter().map(|ty| Input::new(ty, syntax)).collect();
    }
    let mut supplied = None;
    let mut inputs = Vec::new();
    for (i, (param, arg)) in parameters(tcx, tr.def_id)
        .zip(tr.args.types().skip(1))
        .enumerate()
    {
        let mut input = Input::new(arg, syntax);
        if let Some(id) = param {
            let default = tcx.type_of(id).instantiate_identity().skip_norm_wip();
            if adds_evidence(default, tr.args)
                && tcx.type_of(id).instantiate(tcx, tr.args).skip_norm_wip() == arg
            {
                let count = supplied.get_or_insert_with(|| {
                    if root == tr.def_id {
                        written_count(tcx, tr.def_id, syntax)
                    } else {
                        inherited_count(tcx, root, tr.def_id)
                    }
                });
                if count.is_none_or(|n| i >= n) {
                    input.ty = default;
                    input.default_index =
                        Some(tcx.generics_of(tr.def_id).param_def_id_to_index[&id]);
                }
            }
        }
        inputs.push(input);
    }
    if supplied == Some(None) {
        // The default itself may be a bare parameter. Mark the inputs
        // that still carry the confirmed symbols, not just the default.
        for input in &mut inputs {
            input.exact = false;
        }
    }
    inputs
}

// Keep the position of every supplied type. Substituting primitives,
// lifetimes and consts lets rustc collapse coincident parent references
// without losing the distinction between e.g. Packed<A, B> and Same<T>.
fn template<'tcx>(
    tcx: TyCtxt<'tcx>,
    principal: ty::PolyExistentialTraitRef<'tcx>,
    direct: &[Input<'tcx>],
) -> ty::PolyTraitRef<'tcx> {
    principal.map_bound(|obj| {
        let tr = obj.with_self_ty(tcx, tcx.types.unit);
        let defaults: HashSet<_> = direct.iter().filter_map(|i| i.default_index).collect();
        let args = ty::GenericArgs::for_item(tcx, tr.def_id, |p, prior| {
            let arg = tr.args[p.index as usize];
            let Some(t) = arg.as_type() else { return arg };
            if defaults.contains(&p.index) {
                tcx.type_of(p.def_id)
                    .instantiate(tcx, prior)
                    .skip_norm_wip()
                    .into()
            } else if p.index == 0 || t.is_primitive() {
                arg
            } else {
                tcx.mk_param_from_def(p)
            }
        });
        ty::TraitRef::new_from_args(tcx, tr.def_id, args)
    })
}

// Follow parameter positions only through parents that contribute
// inputs to this object. A marker without a projection is not one.
fn forwarded<'tcx>(
    tcx: TyCtxt<'tcx>,
    tr: ty::TraitRef<'tcx>,
    parents: &HashSet<DefId>,
    inputs: &[Input<'tcx>],
) -> HashSet<u32> {
    let indices = |t: Ty<'tcx>| {
        t.walk().filter_map(|a| match a.as_type()?.kind() {
            ty::Param(p) => Some(p.index),
            _ => None,
        })
    };
    let root = ty::Binder::dummy(ty::TraitRef::identity(tcx, tr.def_id));
    let mut used: HashSet<_> = ty::elaborate::supertraits(tcx, root)
        .filter(|p| parents.contains(&p.def_id()))
        .flat_map(|p| p.skip_binder().args.types().skip(1).flat_map(indices))
        .collect();
    // Defaults can refer to earlier parameters, so visit them backwards.
    for input in inputs.iter().rev() {
        if input.default_index.is_some_and(|i| used.contains(&i)) {
            used.extend(indices(input.ty));
        }
    }
    used
}

pub(super) fn object_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    principal: ty::PolyExistentialTraitRef<'tcx>,
    projections: impl Iterator<Item = ty::PolyExistentialProjection<'tcx>>,
    source: &Input<'tcx>,
    frames: &mut Vec<Forwarding<'tcx>>,
) -> Vec<Input<'tcx>> {
    let syntax = source.syntax;
    let tr = principal.skip_binder().with_self_ty(tcx, tcx.types.unit);
    let mut inputs = trait_arguments(tcx, tr.def_id, tr, syntax);
    for input in &mut inputs {
        if input.default_index.is_none() {
            input.forwarding = source.forwarding;
        }
    }
    if tcx.fn_trait_kind_from_def_id(tr.def_id).is_some() {
        return inputs;
    }
    let parents: HashSet<_> = projections
        .map(|p| p.map_bound(|p| p.trait_ref(tcx)))
        .filter(|p| p.def_id() != tr.def_id)
        .collect();
    if parents.is_empty() {
        return inputs;
    }
    let ids: HashSet<_> = parents.iter().map(|p| p.def_id()).collect();
    let root = template(tcx, principal, &inputs);
    let selected: Vec<_> = ty::elaborate::supertraits(tcx, root)
        .filter(|p| ids.contains(&p.def_id()))
        .collect();
    if selected.len() != parents.len() {
        // Substitution merged routes with different parameter sources.
        // The actual parents still establish which types are visible.
        let mut confirmed = Vec::new();
        for parent in parents {
            let base = parent.skip_binder().with_self_ty(tcx, tcx.types.unit);
            confirmed.extend(trait_arguments(tcx, tr.def_id, base, None));
        }
        // Do not add a principal input again if the resolved parent
        // already carries it. Separate inputs and results stay intact.
        let carried: HashSet<_> = confirmed
            .iter()
            .flat_map(|input| input.ty.walk())
            .filter_map(|a| a.as_type())
            .collect();
        let used = forwarded(tcx, tr, &ids, &inputs);
        let positions = tr
            .args
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(i, arg)| arg.as_type().map(|ty| (i as u32, ty)));
        for (input, (index, actual)) in inputs.into_iter().zip(positions) {
            if !used.contains(&index) || !carried.contains(&actual) {
                confirmed.push(input);
            }
        }
        for input in &mut confirmed {
            input.exact = false;
        }
        return confirmed;
    }
    if inputs.iter().any(|i| i.default_index.is_some()) {
        // An omitted U = Wrap<T> contributes Wrap where U is used.
        let used = forwarded(tcx, tr, &ids, &inputs);
        inputs.retain(|input| input.default_index.is_none_or(|i| !used.contains(&i)));
    }
    let frame = frames.len();
    frames.push(Forwarding {
        args: tr.args,
        syntax,
        outer: source.forwarding,
        seen: HashSet::new(),
    });
    for parent in selected {
        for mut input in trait_arguments(tcx, tr.def_id, parent.skip_binder(), None) {
            if input.default_index.is_none() {
                input.forwarding = Some(frame);
            }
            inputs.push(input);
        }
    }
    inputs
}
