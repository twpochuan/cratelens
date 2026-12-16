//! Count repeated uses of the same input across nested signatures.
use super::arity::{
    adds_evidence, forwarded, indices, inherited_count, instantiated, parameters, signature,
    written_count,
};
use super::spelling::Spelling;
use rustc_hir as hir;
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, Ty, TyCtxt};
use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

pub(super) struct Use {
    pub owner: DefId,
    pub parameter: u32,
    pub argument: Option<rustc_span::Span>,
    pub slot: u64,
    pub counted: bool,
}

pub(super) struct Input<'tcx> {
    pub ty: Ty<'tcx>,
    pub syntax: Option<&'tcx hir::Ty<'tcx>>,
    pub exact: bool,
    default_index: Option<u32>,
    pub nested_only: bool,
    forwarding: Option<Rc<Forwarding<'tcx>>>,
}

impl<'tcx> Input<'tcx> {
    pub fn new(ty: Ty<'tcx>, syntax: Option<&'tcx hir::Ty<'tcx>>) -> Self {
        Self {
            ty,
            syntax,
            exact: true,
            default_index: None,
            nested_only: false,
            forwarding: None,
        }
    }

    pub fn nested(&self, ty: Ty<'tcx>, syntax: Option<&'tcx hir::Ty<'tcx>>) -> Self {
        Self {
            forwarding: self.forwarding.clone(),
            ..Self::new(ty, syntax)
        }
    }

    pub fn spelling(&self, tcx: TyCtxt<'tcx>) -> Option<Spelling<'tcx>> {
        let mut site = Spelling::at(self.syntax?);
        if self.nested_only
            && let Some(frame) = &self.forwarding
        {
            site.bind_defaults(tcx, frame.owner, &frame.omitted);
        }
        Some(site)
    }

    pub fn ordinary(&self) -> bool {
        self.default_index.is_some()
    }

    pub fn actual<T: ty::TypeFoldable<TyCtxt<'tcx>>>(&self, tcx: TyCtxt<'tcx>, mut value: T) -> T {
        let mut current = self.forwarding.as_deref();
        while let Some(frame) = current {
            value = crate::compiler::substitute(tcx, value, frame.args);
            current = frame.outer.as_deref();
        }
        value
    }

    // One reference per parameter within this input. Only nested
    // signatures open independent positions inside a repeated argument.
    pub fn repeated(
        &self,
        tcx: TyCtxt<'tcx>,
        index: u32,
        same_slot: bool,
        slot: u64,
        uses: &mut Vec<Use>,
    ) -> (bool, Option<(Self, Option<Spelling<'tcx>>)>) {
        let Some(frame) = &self.forwarding else {
            return (false, None);
        };
        let mut extra = Self::new(frame.args.type_at(index as usize), frame.syntax);
        extra.forwarding = frame.outer.clone();
        let ty = extra.actual(tcx, extra.ty);
        let nested = ty.walk().filter_map(|a| a.as_type()).any(signature);
        let mut seen = frame.seen.borrow_mut();
        // The supplied argument already covers the first use. Ordinary
        // wrappers can forward a callback without repeating its other symbols.
        let repeat = !self.nested_only && !same_slot && !seen.insert((index, false));
        let callback = nested && !seen.insert((index, true));
        // A supplied argument pays for the first forwarded position.
        // It must not pay again at a different site in the test build.
        let written = frame.written.get(index as usize).cloned().flatten();
        if slot != 0 && !self.nested_only && !same_slot && super::arity::recordable(ty) {
            uses.push(Use {
                owner: frame.owner,
                parameter: index,
                argument: written.as_ref().and_then(Spelling::source),
                slot,
                counted: repeat,
            });
        }
        extra.nested_only = !repeat;
        (nested, (repeat || callback).then_some((extra, written)))
    }
}

// The written inputs of one bound may be visited separately. Only
// its omitted arguments and selected parent paths share this state.
struct Forwarding<'tcx> {
    owner: DefId,
    written: Vec<Option<Spelling<'tcx>>>,
    omitted: Vec<(u32, &'tcx hir::Ty<'tcx>)>,
    args: ty::GenericArgsRef<'tcx>,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
    outer: Option<Rc<Self>>,
    seen: RefCell<HashSet<(u32, bool)>>,
}

fn trait_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    root: DefId,
    tr: ty::TraitRef<'tcx>,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
    direct: Option<usize>,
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
            if adds_evidence(id, default, tr.args)
                && tcx.type_of(id).instantiate(tcx, tr.args).skip_norm_wip() == arg
            {
                let count = supplied.get_or_insert_with(|| {
                    if root == tr.def_id {
                        direct.or_else(|| written_count(tcx, tr.def_id, syntax))
                    } else {
                        inherited_count(tcx, root, tr.def_id)
                    }
                });
                if count.is_none_or(|n| i >= n) {
                    input.ty = default;
                    // An omitted callback is written at the default, not its use.
                    input.syntax = id.as_local().and_then(|d| tcx.hir_node_by_def_id(d).ty());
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
    tr: ty::TraitRef<'tcx>,
    direct: &[Input<'tcx>],
) -> ty::TraitRef<'tcx> {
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
}

pub(super) fn object_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    principal: ty::PolyExistentialTraitRef<'tcx>,
    projections: impl Iterator<Item = ty::PolyExistentialProjection<'tcx>>,
    source: &Input<'tcx>,
    written: &[Spelling<'tcx>],
    direct: Option<usize>,
) -> Vec<Input<'tcx>> {
    let syntax = source.syntax;
    let tr = principal.skip_binder().with_self_ty(tcx, tcx.types.unit);
    let mut inputs = trait_arguments(tcx, tr.def_id, tr, syntax, direct);
    for input in &mut inputs {
        input.forwarding = source.forwarding.clone();
    }
    if tcx.fn_trait_kind_from_def_id(tr.def_id).is_some() {
        return inputs;
    }
    let parents: HashSet<_> = projections
        .map(|p| p.map_bound(|p| p.trait_ref(tcx)))
        .filter(|p| p.def_id() != tr.def_id)
        .collect();
    if parents.is_empty() && inputs.iter().all(|i| i.default_index.is_none()) {
        return inputs;
    }
    let ids: HashSet<_> = parents.iter().map(|p| p.def_id()).collect();
    let root = principal.map_bound(|_| template(tcx, tr, &inputs));
    let selected: Vec<_> = if ids.is_empty() {
        Vec::new()
    } else {
        ty::elaborate::supertraits(tcx, root)
            .filter(|p| ids.contains(&p.def_id()))
            .collect()
    };
    let mut used = forwarded(tcx, tr, &ids);
    let overlap = selected.len() != parents.len();
    let mut confirmed = Vec::new();
    if overlap {
        // Substitution merged routes with different parameter sources.
        // The actual parents still establish which types are visible.
        for parent in parents {
            let base = parent.skip_binder().with_self_ty(tcx, tcx.types.unit);
            confirmed.extend(parent_inputs(tcx, tr.def_id, base, None));
        }
        // Only defaults used by a selected parent can suppress a
        // principal input when different parent instantiations overlap.
        for input in inputs.iter().rev() {
            if input.default_index.is_some_and(|i| used.contains(&i)) {
                used.extend(indices(input.ty));
            }
        }
        // Do not add a principal input again if the resolved parent
        // already carries it. Separate inputs and results stay intact.
        let carried: HashSet<_> = confirmed
            .iter()
            .flat_map(|input| input.ty.walk())
            .filter_map(|a| a.as_type())
            .collect();
        let positions = tr
            .args
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(i, arg)| arg.as_type().map(|ty| (i as u32, ty)));
        inputs = inputs
            .into_iter()
            .zip(positions)
            .filter_map(|(input, (index, ty))| {
                (input.default_index.is_some()
                    || !used.contains(&index)
                    || !carried.contains(&source.actual(tcx, ty)))
                .then_some(input)
            })
            .collect();
    }
    // Even partial evidence must resolve defaults in the declaring
    // trait. Its parameter indices may not exist in the outer callback.
    let frame = fill_defaults(
        tr,
        root.skip_binder(),
        &mut inputs,
        used,
        syntax,
        source.forwarding.clone(),
        written,
    );
    if overlap {
        inputs.extend(confirmed);
        for input in &mut inputs {
            input.exact = false;
        }
        return inputs;
    }
    for parent in selected {
        inputs.extend(parent_inputs(
            tcx,
            tr.def_id,
            parent.skip_binder(),
            Some(frame.clone()),
        ));
    }
    inputs
}

// Resolve dependencies symbolically, before restoring the caller's
// types. T and an omitted U=T refer to one input, but two written
// arguments of the same type are still separate sources.
fn fill_defaults<'tcx>(
    tr: ty::TraitRef<'tcx>,
    symbolic: ty::TraitRef<'tcx>,
    inputs: &mut Vec<Input<'tcx>>,
    mut used: HashSet<u32>,
    syntax: Option<&'tcx hir::Ty<'tcx>>,
    outer: Option<Rc<Forwarding<'tcx>>>,
    written: &[Spelling<'tcx>],
) -> Rc<Forwarding<'tcx>> {
    let frame = Rc::new(Forwarding {
        owner: tr.def_id,
        written: Spelling::indexed(tr.args, written),
        omitted: inputs
            .iter()
            .filter_map(|p| Some((p.default_index?, p.syntax?)))
            .collect(),
        args: tr.args,
        syntax,
        outer,
        seen: RefCell::default(),
    });
    let mut forwarded = HashSet::new();
    for input in inputs.iter().rev().filter(|i| i.default_index.is_some()) {
        // A bare alias forwards a position only when it is consumed.
        if !matches!(input.ty.kind(), ty::Param(_))
            || input
                .default_index
                .is_some_and(|i| forwarded.contains(&i) || used.contains(&i))
        {
            forwarded.extend(indices(input.ty));
        }
        if input.default_index.is_some_and(|i| used.contains(&i)) {
            used.extend(indices(input.ty));
        } else {
            for part in input
                .ty
                .walk()
                .filter_map(|a| a.as_type())
                .filter(|&ty| signature(ty))
            {
                used.extend(indices(part));
            }
        }
    }
    let mut callbacks = Vec::new();
    inputs.retain_mut(|input| {
        if let Some(i) = input.default_index {
            if used.contains(&i) {
                return false;
            }
            // Count ordinary symbols where each default introduces them.
            // Traverse nested signatures only at the final positions that
            // receive them, after substituting the earlier defaults.
            if !forwarded.contains(&i) && !matches!(input.ty.kind(), ty::Param(_)) {
                let mut callback = Input::new(symbolic.args.type_at(i as usize), input.syntax);
                callback.forwarding = Some(frame.clone());
                callback.nested_only = true;
                callback.exact = input.exact;
                callbacks.push(callback);
            }
        } else {
            input.forwarding = frame.outer.clone();
        }
        true
    });
    inputs.extend(callbacks);
    frame
}

fn parent_inputs<'tcx>(
    tcx: TyCtxt<'tcx>,
    root: DefId,
    base: ty::TraitRef<'tcx>,
    outer: Option<Rc<Forwarding<'tcx>>>,
) -> Vec<Input<'tcx>> {
    let mut inputs = trait_arguments(tcx, root, base, None, None);
    if inputs.iter().any(|input| input.default_index.is_some()) {
        let symbolic = template(tcx, base, &inputs);
        fill_defaults(
            base,
            symbolic,
            &mut inputs,
            HashSet::new(),
            None,
            outer,
            &[],
        );
    } else {
        for input in &mut inputs {
            input.forwarding = outer.clone();
        }
    }
    inputs
}

pub(super) fn bound_arguments<'tcx>(
    tcx: TyCtxt<'tcx>,
    id: DefId,
    supplied: &[Ty<'tcx>],
    args: &'tcx hir::GenericArgs<'tcx>,
    parents: HashSet<DefId>,
) -> Vec<Input<'tcx>> {
    let mut inputs = Vec::new();
    for def in parameters(tcx, id).skip(supplied.len()).flatten() {
        let ty = tcx.type_of(def).instantiate_identity().skip_norm_wip();
        let syntax = def.as_local().and_then(|d| tcx.hir_node_by_def_id(d).ty());
        let mut input = Input::new(ty, syntax);
        input.default_index = Some(tcx.generics_of(id).param_def_id_to_index[&def]);
        inputs.push(input);
    }
    if inputs.is_empty() && parents.is_empty() {
        return inputs;
    }
    let tr = ty::TraitRef::new_from_args(tcx, id, instantiated(tcx, id, supplied));
    let root = template(tcx, tr, &inputs);
    let used = forwarded(tcx, tr, &parents);
    let written: Vec<_> = super::arity::arguments(args).map(Spelling::at).collect();
    let frame = fill_defaults(tr, root, &mut inputs, used, None, None, &written);
    if !parents.is_empty() {
        for parent in ty::elaborate::supertraits(tcx, ty::Binder::dummy(root))
            .filter(|p| parents.contains(&p.def_id()))
        {
            inputs.extend(parent_inputs(
                tcx,
                id,
                parent.skip_binder(),
                Some(frame.clone()),
            ));
        }
    }
    inputs
}
