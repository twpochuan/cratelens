use super::templates::{Parameter, Templates};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{self as hir, HirId, def_id::LocalDefId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, ExpnId, Span, SyntaxContext};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) fn call_chain(span: Span) -> impl Iterator<Item = Span> {
    std::iter::successors(Some(span), |s| {
        s.from_expansion()
            .then(|| s.ctxt().outer_expn_data().call_site)
    })
}

pub(super) fn emitted_by(span: Span, expn: ExpnId) -> bool {
    call_chain(span).any(|s| s.from_expansion() && s.ctxt().outer_expn() == expn)
}

// A macro can receive an expression or a whole item through another
// expansion. Compare them before both collapse to the outermost call.
pub(super) fn receives(outer: Span, input: Span) -> bool {
    call_chain(outer).skip(1).any(|call| {
        call_chain(input)
            .any(|arg| call.ctxt() == arg.ctxt() && call.contains(arg) && !call.source_equal(arg))
    })
}

// Use the outer guard on each receiving node. A nested cfg_attr
// may be present in only one build. The call cannot receive itself.
pub(super) fn receiver(
    tcx: TyCtxt<'_>,
    templates: &mut Templates,
    attrs: &[hir::Attribute],
    site: Span,
) -> Option<Span> {
    templates
        .guards(tcx, attrs)
        .filter(|a| receives(*a, site))
        .max_by_key(|a| a.hi() - a.lo())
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
            // The inner match of a for loop reads next(). The outer
            // match holds the iterable passed to IntoIterator::into_iter.
            hir::ExprKind::Match(_, _, hir::MatchSource::ForLoopDesugar) => {
                tcx.hir_parent_iter(expr.hir_id).find_map(|(_, parent)| {
                    if let hir::Node::Expr(outer) = parent
                        && let hir::ExprKind::Match(iter, [_], hir::MatchSource::ForLoopDesugar) =
                            outer.kind
                        && let hir::ExprKind::Call(_, [input]) = iter.kind
                    {
                        Some(input)
                    } else {
                        None
                    }
                })
            }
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
    params: &'a [Parameter<LocalDefId>],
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

    fn visit_lit(&mut self, id: HirId, lit: hir::Lit, _negated: bool) {
        self.input(id, lit.span);
    }

    fn visit_pat(&mut self, pat: &'tcx hir::Pat<'tcx>) {
        if !self.input(pat.hir_id, pat.span) {
            if let hir::PatKind::Binding(_, _, ident, _) = pat.kind {
                self.input(pat.hir_id, ident.span);
            }
            intravisit::walk_pat(self, pat);
        }
    }

    fn visit_pat_field(&mut self, field: &'tcx hir::PatField<'tcx>) {
        self.input(field.hir_id, field.ident.span);
        intravisit::walk_pat_field(self, field);
    }

    fn visit_expr_field(&mut self, field: &'tcx hir::ExprField<'tcx>) {
        self.input(field.hir_id, field.ident.span);
        intravisit::walk_expr_field(self, field);
    }

    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        if !self.input(expr.hir_id, expr.span) {
            self.walk_expression(expr);
        }
    }
}

impl<'tcx> Substitutions<'_, 'tcx> {
    fn walk_expression(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        if let hir::ExprKind::Field(_, field) = expr.kind {
            self.input(expr.hir_id, field.span);
        }
        intravisit::walk_expr(self, expr);
    }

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
                crate::compiler::conditional(self.tcx.hir_attrs(node))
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

    fn parameter(&mut self, index: usize) {
        if let Some(param) = self.params.get(index) {
            for &span in &param.bindings {
                self.input(self.call, span);
            }
        }
    }

    // Repeated parameters and bounds can share the entire type. Only
    // inspect the receiving parameter or the subject of this predicate.
    pub(super) fn repeated_subject(&mut self) {
        let tcx = self.tcx;
        let mut id = self.call;
        if !matches!(tcx.hir_node(id), hir::Node::Ty(_) | hir::Node::TraitRef(_)) {
            return;
        }
        let owner = id.owner;
        for (parent, node) in tcx
            .hir_parent_iter(id)
            .take_while(|(p, _)| p.owner == owner)
        {
            if let hir::Node::WherePredicate(p) = node
                && let hir::WherePredicateKind::BoundPredicate(bound) = p.kind
            {
                let subject = bound.bounded_ty;
                // An impl Trait bound has moved out of the input into
                // a predicate. Follow the compiler's synthetic parameter.
                if bound.origin == hir::PredicateOrigin::ImplTrait {
                    if let Some((def, _)) = subject.as_generic_param()
                        && let Some(local) = def.as_local()
                        && let Some(i) = self
                            .params
                            .iter()
                            .position(|p| p.impl_traits.contains(&local))
                    {
                        self.parameter(i);
                    }
                } else if !self.input(self.call, subject.span) {
                    intravisit::walk_unambig_ty(self, subject);
                }
                return;
            }
            if parent == owner.into()
                && let Some(decl) = node.fn_decl()
                && let Some(index) = decl.inputs.iter().position(|p| p.hir_id == id)
            {
                self.parameter(index);
            }
            id = parent;
        }
    }
}

pub(super) fn collect<'a, 'tcx>(
    tcx: TyCtxt<'tcx>,
    invocation: Span,
    call: HirId,
    params: &'a [Parameter<LocalDefId>],
    roots: &'a BTreeMap<BytePos, Span>,
    nested: &HashMap<SyntaxContext, Vec<Span>>,
    templates: &mut Templates,
) -> Substitutions<'a, 'tcx> {
    let mut inputs = Substitutions {
        tcx,
        invocation,
        call,
        params,
        roots,
        projects: false,
        guarded: Vec::new(),
        direct: BTreeSet::new(),
        uncertain: BTreeSet::new(),
    };
    let site = tcx.hir_span_with_body(call);
    let mut project = |inputs: &mut Substitutions<'_, '_>, span: Span| {
        inputs.projects = false;
        inputs.guarded.clear();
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
    };
    project(&mut inputs, site);
    match tcx.hir_node(call) {
        hir::Node::Expr(expr) => inputs.walk_expression(expr),
        hir::Node::Ty(ty) => intravisit::walk_unambig_ty(&mut inputs, ty),
        hir::Node::TraitRef(trait_ref) => intravisit::walk_trait_ref(&mut inputs, trait_ref),
        hir::Node::Block(block) => intravisit::walk_block(&mut inputs, block),
        hir::Node::Pat(pat) => {
            // A selector on a sibling field must not erase an independent
            // binding on this pattern or an input to its matched value.
            if let hir::PatKind::Struct(ref path, fields, _) = pat.kind {
                inputs.visit_qpath(path, pat.hir_id, pat.span);
                for field in fields {
                    project(&mut inputs, field.span);
                    inputs.visit_pat_field(field);
                }
            } else {
                intravisit::walk_pat(&mut inputs, pat);
            }
            if let Some(value) = matched_value(tcx, call) {
                // A selector can be the entire matched value. Look for
                // its invocation in the pattern's expansion context.
                project(
                    &mut inputs,
                    value
                        .span
                        .find_ancestor_in_same_ctxt(site)
                        .unwrap_or(value.span),
                );
                inputs.call = value.hir_id;
                inputs.visit_expr(value);
            }
        }
        _ => unreachable!("unexpected substitution source"),
    }
    inputs
}
