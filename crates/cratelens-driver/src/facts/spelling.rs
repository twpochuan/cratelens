//! Pair nested public callbacks with their spelling before lowering.
use super::arity::arguments;
use rustc_hir as hir;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::DefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_middle::ty::{self, Ty, TyCtxt};
use std::rc::Rc;

// Walk only as far as the next signature. An alias may duplicate or
// reorder arguments with identical resolved types. Follow its formal
// parameters back to the supplied syntax, even through foreign metadata.
#[derive(Clone, Copy)]
enum Origin<'tcx> {
    Local(&'tcx hir::Ty<'tcx>),
    Metadata(DefId, Ty<'tcx>),
}

#[derive(Clone)]
pub(super) struct Spelling<'tcx> {
    origin: Origin<'tcx>,
    args: Rc<Vec<(DefId, Spelling<'tcx>)>>,
}

impl<'tcx> Spelling<'tcx> {
    pub fn at(ty: &'tcx hir::Ty<'tcx>) -> Self {
        Self {
            origin: Origin::Local(ty),
            args: Default::default(),
        }
    }

    // A default such as W=(V,fn(U)) can contain a callback supplied
    // by V before its own written callback. Expand only earlier defaults
    // here. Written arguments are restored when their parameter is used.
    pub fn bind_defaults(
        &mut self,
        tcx: TyCtxt<'tcx>,
        owner: DefId,
        defaults: &[(u32, &'tcx hir::Ty<'tcx>)],
    ) {
        for &(index, ty) in defaults {
            if matches!(self.origin,Origin::Local(t) if t.hir_id==ty.hir_id) {
                break;
            }
            let param = tcx.generics_of(owner).param_at(index as usize, tcx);
            let value = self.child(ty);
            Rc::make_mut(&mut self.args).push((param.def_id, value));
        }
    }

    pub fn source(&self) -> Option<rustc_span::Span> {
        match self.origin {
            Origin::Local(t) => Some(t.span),
            Origin::Metadata(..) => None,
        }
    }

    pub fn indexed(args: ty::GenericArgsRef<'tcx>, written: &[Self]) -> Vec<Option<Self>> {
        let mut supplied = written.iter();
        args.iter()
            .enumerate()
            .map(|(i, a)| {
                if i > 0 && a.as_type().is_some() {
                    supplied.next().cloned()
                } else {
                    None
                }
            })
            .collect()
    }

    fn child(&self, ty: &'tcx hir::Ty<'tcx>) -> Self {
        Self {
            origin: Origin::Local(ty),
            args: self.args.clone(),
        }
    }

    fn binding(&self, id: DefId) -> Option<Self> {
        self.args
            .iter()
            .find(|(def, _)| *def == id)
            .map(|(_, arg)| arg.clone())
    }

    fn metadata(&self, owner: DefId, ty: Ty<'tcx>) -> Self {
        Self {
            origin: Origin::Metadata(owner, ty),
            args: self.args.clone(),
        }
    }

    pub fn matches(&self, principal: Option<DefId>) -> bool {
        if let Some(id) = principal {
            self.arguments(id).is_some()
                || matches!(self.origin, Origin::Metadata(_, t) if matches!(t.kind(), ty::Dynamic(b, _) if b.principal_def_id() == Some(id)))
        } else {
            self.pointer().is_some()
                || matches!(self.origin, Origin::Metadata(_, t) if matches!(t.kind(), ty::FnPtr(..)))
        }
    }

    pub fn pointer(&self) -> Option<(&'tcx hir::Ty<'tcx>, &'tcx hir::FnDecl<'tcx>)> {
        if let Origin::Local(ty) = self.origin
            && let hir::TyKind::FnPtr(ptr) = ty.kind
        {
            Some((ty, ptr.decl))
        } else {
            None
        }
    }

    pub fn parameter(&self, index: usize) -> Option<Self> {
        if let Origin::Metadata(def, t) = self.origin
            && let ty::FnPtr(sig, _) = t.kind()
        {
            let child = sig.skip_binder().inputs_and_output.get(index)?;
            return Some(self.metadata(def, *child));
        }
        let (_, decl) = self.pointer()?;
        if index == decl.inputs.len()
            && let hir::FnRetTy::Return(output) = decl.output
        {
            Some(self.child(output))
        } else {
            decl.inputs.get(index).map(|p| self.child(p))
        }
    }

    fn arguments(&self, id: DefId) -> Option<&'tcx hir::GenericArgs<'tcx>> {
        let Origin::Local(ty) = self.origin else {
            return None;
        };
        let hir::TyKind::TraitObject(bounds, _) = ty.kind else {
            return None;
        };
        let b = bounds
            .iter()
            .find(|b| b.trait_ref.trait_def_id() == Some(id))?;
        Some(b.trait_ref.path.segments.last()?.args())
    }

    pub fn written_count(&self, id: DefId) -> Option<usize> {
        self.arguments(id).map(|args| arguments(args).count())
    }

    pub fn inputs(&self, tcx: TyCtxt<'tcx>, id: DefId) -> Vec<Self> {
        if let Some(args) = self.arguments(id) {
            if let Some((params, _)) = args.paren_sugar_inputs_output() {
                return params.iter().map(|p| self.child(p)).collect();
            }
            return arguments(args).map(|p| self.child(p)).collect();
        }
        if let Origin::Metadata(owner, t) = self.origin
            && let ty::Dynamic(bounds, _) = t.kind()
            && let Some(tr) = bounds.principal()
            && tr.def_id() == id
        {
            let tr = tr.skip_binder();
            if tcx.fn_trait_kind_from_def_id(id).is_some()
                && let ty::Tuple(inputs) = tr.args.type_at(0).kind()
            {
                return inputs.iter().map(|p| self.metadata(owner, p)).collect();
            }
            return tr.args.types().map(|p| self.metadata(owner, p)).collect();
        }
        Vec::new()
    }

    pub fn result(&self, tcx: TyCtxt<'tcx>, id: DefId, item: DefId) -> Option<Self> {
        if let Origin::Metadata(owner, t) = self.origin
            && let ty::Dynamic(bounds, _) = t.kind()
        {
            let projection = bounds
                .projection_bounds()
                .find(|p| p.skip_binder().def_id == item)?;
            return Some(self.metadata(owner, projection.skip_binder().term.as_type()?));
        }
        let args = self.arguments(id)?;
        if let Some((_, output)) = args.paren_sugar_inputs_output() {
            return Some(self.child(output));
        }
        let parent = tcx.parent(item);
        let constraint = args.constraints.iter().find(|c| {
            tcx.associated_items(parent)
                .find_by_ident_and_kind(tcx, c.ident, ty::AssocTag::Type, parent)
                .is_some_and(|a| a.def_id == item)
        })?;
        constraint.ty().map(|t| self.child(t))
    }
}

pub(super) struct Signatures<'tcx> {
    tcx: TyCtxt<'tcx>,
    context: Spelling<'tcx>,
    positions: Vec<Spelling<'tcx>>,
    remaining: usize,
}

impl<'tcx> Signatures<'tcx> {
    fn visit_source(&mut self, source: Spelling<'tcx>) {
        if self.remaining == 0 {
            return;
        }
        self.remaining -= 1;
        let saved = std::mem::replace(&mut self.context, source);
        match self.context.origin {
            Origin::Local(t) => intravisit::walk_unambig_ty(self, t),
            Origin::Metadata(def, t) => {
                // Foreign syntax cannot supply a position. Reserve its
                // own callback slot so it cannot take the next local one.
                let mut parts = t.walk();
                while self.remaining > 0
                    && let Some(arg) = parts.next()
                {
                    let Some(ty) = arg.as_type() else { continue };
                    match ty.kind() {
                        ty::Param(p) => {
                            let id = self
                                .tcx
                                .generics_of(def)
                                .param_at(p.index as usize, self.tcx)
                                .def_id;
                            if let Some(bound) = self.context.binding(id) {
                                self.visit_source(bound);
                                parts.visited.clear();
                            }
                        }
                        ty::FnPtr(..) | ty::Dynamic(..) => {
                            parts.skip_current_subtree();
                            parts.visited.clear();
                            self.positions.push(self.context.metadata(def, ty));
                            self.remaining -= 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        self.context = saved;
    }

    fn origin(&self, id: DefId, owner: DefId) -> Origin<'tcx> {
        if let Some(local) = id.as_local()
            && let Some(t) = self.tcx.hir_node_by_def_id(local).ty()
        {
            Origin::Local(t)
        } else {
            Origin::Metadata(
                owner,
                self.tcx.type_of(id).instantiate_identity().skip_norm_wip(),
            )
        }
    }

    fn applied(&mut self, path: &hir::Path<'tcx>, def: DefId, alias: bool) {
        let mut written = arguments(path.segments.last().unwrap().args());
        let mut args = Rc::new(Vec::new());
        for p in &self.tcx.generics_of(def).own_params {
            let ty::GenericParamDefKind::Type { has_default, .. } = p.kind else {
                continue;
            };
            let arg = if let Some(t) = written.next() {
                self.context.child(t)
            } else if has_default {
                Spelling {
                    origin: self.origin(p.def_id, def),
                    args: args.clone(),
                }
            } else {
                break;
            };
            if !alias {
                self.visit_source(arg.clone());
            }
            Rc::make_mut(&mut args).push((p.def_id, arg));
        }
        if alias {
            self.visit_source(Spelling {
                origin: self.origin(def, def),
                args,
            });
        }
    }

    pub fn collect(
        tcx: TyCtxt<'tcx>,
        context: Option<Spelling<'tcx>>,
        budget: &mut usize,
    ) -> Result<Vec<Spelling<'tcx>>, &'static str> {
        let Some(context) = context else {
            return Ok(Vec::new());
        };
        let mut v = Self {
            tcx,
            context: context.clone(),
            positions: Vec::new(),
            remaining: *budget,
        };
        v.visit_source(context);
        *budget = v.remaining;
        if v.remaining == 0 {
            return Err(
                "public type expansion exceeded the callback source budget. Simplify nested callback aliases",
            );
        }
        v.positions.reverse();
        Ok(v.positions)
    }
}

impl<'tcx> Visitor<'tcx> for Signatures<'tcx> {
    fn visit_ty(&mut self, t: &'tcx hir::Ty<'tcx, hir::AmbigArg>) {
        if self.remaining == 0 {
            return;
        }
        // Opaque bounds are visited separately. Their signatures
        // cannot supply the syntax of a later sibling.
        if matches!(t.kind, hir::TyKind::OpaqueDef(_)) {
            return;
        }
        if matches!(t.kind, hir::TyKind::FnPtr(_) | hir::TyKind::TraitObject(..)) {
            self.positions.push(self.context.child(t.as_unambig_ty()));
            self.remaining -= 1;
            return;
        }
        if let hir::TyKind::Path(hir::QPath::Resolved(_, path)) = t.kind {
            match path.res {
                Res::Def(
                    kind @ (DefKind::TyAlias | DefKind::Struct | DefKind::Enum | DefKind::Union),
                    def,
                ) => {
                    self.applied(path, def, kind == DefKind::TyAlias);
                    return;
                }
                Res::Def(DefKind::TyParam, id) if let Some(arg) = self.context.binding(id) => {
                    self.visit_source(arg);
                    return;
                }
                Res::SelfTyAlias { alias_to, .. }
                    if let Some(local) = alias_to.as_local()
                        && let Some(ty) = self.tcx.hir_node_by_def_id(local).ty() =>
                {
                    self.visit_source(self.context.child(ty));
                    return;
                }
                _ => {}
            }
        }
        intravisit::walk_ty(self, t);
    }
}
