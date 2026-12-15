use super::templates::Templates;
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{self as hir, HirId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, Span, SyntaxContext};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) fn call_chain(span: Span) -> impl Iterator<Item = Span> {
    std::iter::successors(Some(span), |s| {
        s.from_expansion()
            .then(|| s.ctxt().outer_expn_data().call_site)
    })
}

// A reference and its emitting macro must use the same inputs. A
// callee's arguments belong to the parent call. Field reads, types,
// function values and unsafe blocks carry their own substitutions.
pub(super) fn input_node(tcx: TyCtxt<'_>, id: HirId) -> Option<HirId> {
    match tcx.hir_node(id) {
        hir::Node::Expr(_)
            if let hir::Node::Expr(parent) = tcx.parent_hir_node(id)
                && let hir::ExprKind::Call(callee, _) = parent.kind
                && callee.hir_id == id =>
        {
            Some(parent.hir_id)
        }
        hir::Node::Expr(_)
        | hir::Node::Ty(_)
        | hir::Node::Block(_)
        | hir::Node::Pat(_)
        | hir::Node::TraitRef(_) => Some(id),
        _ => None,
    }
}

// A pattern reads from its initializer or scrutinee. Inputs in the
// arm body cannot distinguish two occurrences of a field pattern.
fn matched_value(tcx: TyCtxt<'_>, id: HirId) -> Option<&hir::Expr<'_>> {
    let (_, owner) = tcx.hir_parent_iter(id).find(|(_, node)| {
        !matches!(
            node,
            hir::Node::Pat(_) | hir::Node::PatField(_) | hir::Node::Arm(_)
        )
    })?;
    match owner {
        hir::Node::LetStmt(local) => local.init,
        hir::Node::Expr(expr) => match expr.kind {
            hir::ExprKind::Let(local) => Some(local.init),
            hir::ExprKind::Match(value, ..) => Some(value),
            _ => None,
        },
        _ => None,
    }
}

// A computed argument such as `$n + 1` shares its template span across
// repetitions. The outermost expression substituted for `$n` still points
// into the invocation. An argument selected by cfg can vary within one call.
pub(super) struct Substitutions<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    invocation: Span,
    call: HirId,
    roots: &'a BTreeMap<BytePos, Span>,
    projects: bool,
    guarded: Vec<Span>,
    pub(super) direct: BTreeSet<BytePos>,
    pub(super) uncertain: BTreeSet<BytePos>,
}

impl<'tcx> Visitor<'tcx> for Substitutions<'_, 'tcx> {
    type NestedFilter = rustc_middle::hir::nested_filter::OnlyBodies;
    fn maybe_tcx(&mut self) -> Self::MaybeTyCtxt {
        self.tcx
    }

    // A generic argument can be the only input to a repeated call.
    // It follows the same projection rules as a value argument.
    fn visit_ty(&mut self, ty: &'tcx hir::Ty<'tcx, hir::AmbigArg>) {
        if !self.input(ty.hir_id, ty.span) {
            intravisit::walk_ty(self, ty);
        }
    }

    // An ident or path fragment can retain its argument span only on
    // a path segment. Its generic arguments can carry further inputs.
    fn visit_path_segment(&mut self, segment: &'tcx hir::PathSegment<'tcx>) {
        self.input(segment.hir_id, segment.ident.span);
        intravisit::walk_path_segment(self, segment);
    }

    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        if !self.input(expr.hir_id, expr.span) {
            intravisit::walk_expr(self, expr);
        }
    }
}

impl Substitutions<'_, '_> {
    fn input(&mut self, id: HirId, span: Span) -> bool {
        let site = span.source_callsite();
        if !self.invocation.contains(site) || self.invocation.source_equal(site) {
            return false;
        }
        // A nested input macro can select a different expression in each
        // unit or forward a token without preserving any expansion context.
        let input = self
            .roots
            .range(self.invocation.lo()..=site.lo())
            .map(|(_, input)| *input)
            .find(|input| {
                self.invocation.contains(*input)
                    && !self.invocation.source_equal(*input)
                    && input.contains(site)
            })
            .unwrap_or(site);
        let offset = input.lo() - self.invocation.lo();
        let conditional = std::iter::once(id)
            .chain(self.tcx.hir_parent_id_iter(id))
            .take_while(|&node| node != self.call)
            .any(|node| {
                hir::find_attr!(self.tcx.hir_attrs(node), CfgTrace(..) | CfgAttrTrace)
                    || !self.guarded.is_empty()
                        && call_chain(self.tcx.hir_span_with_body(node))
                            .take_while(|span| span.from_expansion())
                            .any(|span| self.guarded.contains(&span))
            });
        if self.projects || conditional {
            self.uncertain.insert(offset);
        } else {
            self.direct.insert(offset);
        }
        true
    }
}

pub(super) fn collect<'a, 'tcx>(
    tcx: TyCtxt<'tcx>,
    invocation: Span,
    call: HirId,
    roots: &'a BTreeMap<BytePos, Span>,
    nested: &HashMap<SyntaxContext, Vec<Span>>,
    templates: &mut Templates,
) -> Substitutions<'a, 'tcx> {
    let mut inputs = Substitutions {
        tcx,
        invocation,
        call,
        roots,
        projects: false,
        guarded: Vec::new(),
        direct: BTreeSet::new(),
        uncertain: BTreeSet::new(),
    };
    let value = if matches!(tcx.hir_node(call), hir::Node::Pat(_)) {
        matched_value(tcx, call)
    } else {
        None
    };
    let span = value.map_or_else(|| tcx.hir_span_with_body(call), |v| v.span);
    if let Some(sites) = nested.get(&span.ctxt())
        && let Some(template) = templates.at(tcx, span)
    {
        for &site in sites.iter().filter(|s| span.contains(**s)) {
            if template.guarded(span, site) {
                inputs.guarded.push(site);
            } else if template.projects(site) {
                inputs.projects = true;
            }
        }
    }
    match tcx.hir_node(call) {
        hir::Node::Expr(expr) => intravisit::walk_expr(&mut inputs, expr),
        hir::Node::Ty(ty) => intravisit::walk_unambig_ty(&mut inputs, ty),
        hir::Node::TraitRef(trait_ref) => intravisit::walk_trait_ref(&mut inputs, trait_ref),
        hir::Node::Block(block) => intravisit::walk_block(&mut inputs, block),
        hir::Node::Pat(_) => {
            if let Some(value) = value {
                inputs.call = value.hir_id;
                inputs.visit_expr(value);
            }
        }
        _ => unreachable!("unexpected substitution source"),
    }
    inputs.uncertain.retain(|p| !inputs.direct.contains(p));
    inputs
}
