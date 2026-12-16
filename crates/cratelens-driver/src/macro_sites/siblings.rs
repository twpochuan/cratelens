//! Stable sibling evidence for repeated macro inputs.

use super::substitutions::receives;
use super::templates::Templates;
use rustc_hir::{self as hir, HirId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{DesugaringKind, Span, SyntaxContext};
use std::collections::HashMap;

fn candidate(node: hir::Node<'_>) -> Option<(Span, bool)> {
    let (span, block) = match node {
        hir::Node::Expr(e) => (e.span, matches!(e.kind, hir::ExprKind::Block(..))),
        hir::Node::LetStmt(local) => (local.span, false),
        hir::Node::ExprField(f) => (f.span, false),
        hir::Node::Arm(a) => (a.span, false),
        _ => return None,
    };
    // Each lowered for loop has its own context. Compare the written
    // loop templates while keeping the original HIR nodes for guards.
    let span = if span.is_desugaring(DesugaringKind::ForLoop) {
        span.ctxt().outer_expn_data().call_site
    } else {
        span
    };
    span.from_expansion()
        .then_some((span.with_parent(None), block))
}

#[derive(Default)]
pub(super) struct Siblings {
    receivers: HashMap<SyntaxContext, usize>,
    positions: HashMap<HirId, u64>,
}

impl Siblings {
    fn index(
        tcx: TyCtxt<'_>,
        templates: &mut Templates,
        nodes: impl Iterator<Item = HirId>,
    ) -> Self {
        let mut result = Self::default();
        let mut groups = HashMap::<_, Vec<_>>::new();
        for id in nodes {
            if let Some(key) = candidate(tcx.hir_node(id)) {
                groups.entry(key).or_default().push(id);
            }
        }
        for ((span, block), mut ids) in groups {
            let Some(template) = templates.at(tcx, span) else {
                continue;
            };
            if !block && (ids.len() < 2 || template.repetition(span).is_none()) {
                continue;
            }
            let projects = block && template.projects(span);
            let variable = template.selects_iteration(span);
            // An interpolated attribute can be an ordinary lint. Skip
            // removable siblings without shifting the fixed ones.
            let mut stable = false;
            ids.retain(|&id| {
                let fixed = templates.guards(tcx, tcx.hir_attrs(id)).next().is_none();
                stable |= fixed;
                fixed || !variable
            });
            if projects && stable {
                *result.receivers.entry(span.ctxt()).or_default() += 1;
            }
            if ids.len() > 1 {
                result.positions.extend(ids.into_iter().zip(0..));
            }
        }
        result
    }
}

// Only direct siblings from the same repetition can supply a stable
// relative position. A block can also receive a caller argument.
pub(super) fn position(
    tcx: TyCtxt<'_>,
    id: HirId,
    site: Span,
    templates: &mut Templates,
    groups: &mut HashMap<HirId, Siblings>,
) -> Option<(Span, Option<u64>)> {
    let node = tcx.hir_node(id);
    let (span, block) = candidate(node)?;
    let parent = match tcx.parent_hir_node(id) {
        hir::Node::Stmt(stmt) => tcx.parent_hir_node(stmt.hir_id),
        parent => parent,
    };
    let template = templates.at(tcx, span)?;
    let repeated = template.repetition(span).is_some();
    if !repeated && !(block && template.projects(span) && receives(span, site)) {
        return None;
    }
    let (container, siblings) = match parent {
        hir::Node::Block(b) => {
            if repeated && b.stmts.is_empty() {
                return block.then_some((span, None));
            }
            let group = groups.entry(b.hir_id).or_insert_with(|| {
                let exprs = b.stmts.iter().filter_map(|s| match s.kind {
                    hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) => Some(e.hir_id),
                    hir::StmtKind::Let(local) => Some(local.hir_id),
                    _ => None,
                });
                Siblings::index(tcx, templates, exprs.chain(b.expr.map(|e| e.hir_id)))
            });
            (b.span, group)
        }
        hir::Node::Expr(e) => {
            use hir::ExprKind::{Array, Call, Match, MethodCall, Struct, Tup};
            let entry = groups.entry(e.hir_id);
            let group = match (e.kind, node) {
                (Struct(_, fields, _), hir::Node::ExprField(_)) => entry.or_insert_with(|| {
                    Siblings::index(tcx, templates, fields.iter().map(|f| f.hir_id))
                }),
                (Match(_, arms, hir::MatchSource::Normal), hir::Node::Arm(_)) => entry
                    .or_insert_with(|| {
                        Siblings::index(tcx, templates, arms.iter().map(|a| a.hir_id))
                    }),
                (Call(f, _) | MethodCall(_, f, _, _), _) if f.hir_id == id => return None,
                (Array(args) | Tup(args) | Call(_, args) | MethodCall(_, _, args, _), _) => entry
                    .or_insert_with(|| {
                        Siblings::index(tcx, templates, args.iter().map(|e| e.hir_id))
                    }),
                _ => return None,
            };
            (e.span, group)
        }
        _ => return None,
    };
    if repeated {
        let position = siblings.positions.get(&id).copied();
        return (block || position.is_some()).then_some((span, position));
    }
    if siblings.receivers.get(&span.ctxt()).copied().unwrap_or(0) > 1 {
        return Some((span, None));
    }
    // Alternative definitions can wrap a single call. Only the receiving
    // invocation can distinguish them from two written forwarding sites.
    let caller = span.ctxt().outer_expn_data().call_site;
    (span.ctxt() != container.ctxt() && caller.from_expansion()).then_some((caller, None))
}
