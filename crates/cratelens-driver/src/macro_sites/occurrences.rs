use rustc_ast::token::{Delimiter, TokenKind};
use rustc_ast::tokenstream::{AttrTokenStream, AttrTokenTree, TokenStream, TokenTree};
use rustc_ast::{ast, visit};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{self as hir, HirId, def_id::DefId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, ExpnId, Span, SyntaxContext};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
struct Groups {
    inputs: Vec<BTreeSet<BytePos>>,
    by_offset: HashMap<BytePos, Vec<usize>>,
}

impl Groups {
    fn insert(&mut self, inputs: BTreeSet<BytePos>) {
        for &offset in &inputs {
            self.by_offset
                .entry(offset)
                .or_default()
                .push(self.inputs.len());
        }
        self.inputs.push(inputs);
    }

    // Start with the rarest surviving input. A shared prefix alone
    // cannot distinguish which of several repetitions a call came from.
    fn unique(&self, offsets: &BTreeSet<BytePos>) -> Option<u64> {
        let candidates = offsets
            .iter()
            .filter_map(|p| self.by_offset.get(p))
            .min_by_key(|v| v.len())?;
        let mut matching = candidates
            .iter()
            .map(|&i| &self.inputs[i])
            .filter(|group| group.is_superset(offsets));
        let first = matching.next()?;
        matching
            .all(|other| other == first)
            .then(|| fingerprint(first))
    }
}

pub(super) fn fingerprint(inputs: &BTreeSet<BytePos>) -> u64 {
    let mut hash = DefaultHasher::new();
    inputs.hash(&mut hash);
    hash.finish()
}

#[derive(Default)]
pub(crate) struct Expansions {
    pub(crate) ambiguous: BTreeSet<u64>,
    outputs: HashMap<ExpnId, BTreeSet<BytePos>>,
    indirect: HashMap<ExpnId, BTreeMap<u64, BTreeSet<BytePos>>>,
    roots: BTreeMap<BytePos, Span>,
    nested: HashMap<SyntaxContext, Vec<Span>>,
    groups: HashMap<Span, Groups>,
    matched: HashMap<HirId, Option<u64>>,
    repetitions: HashMap<DefId, Vec<Span>>,
}

// An attributed expression can keep both inputs of pick!($a, $b) even
// when lowering retains just one. Record positions, never token values.
impl<'a> visit::Visitor<'a> for Expansions {
    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if expr.span.from_expansion()
            && !expr.attrs.is_empty()
            && let Some(tokens) = &expr.tokens
        {
            let mut inputs = BTreeSet::new();
            collect(
                &tokens.to_attr_token_stream(),
                expr.span.source_callsite(),
                &mut inputs,
            );
            if !inputs.is_empty() {
                self.groups
                    .entry(expr.span.with_parent(None))
                    .or_default()
                    .insert(inputs);
            }
        }
        visit::walk_expr(self, expr);
    }
}

fn collect(tokens: &AttrTokenStream, invocation: Span, inputs: &mut BTreeSet<BytePos>) {
    for tree in tokens.0.iter() {
        match tree {
            AttrTokenTree::Token(t, _)
                if t.span.ctxt().is_root() && invocation.contains(t.span) =>
            {
                inputs.insert(t.span.lo() - invocation.lo());
            }
            AttrTokenTree::Delimited(spans, _, _, nested) => {
                // Empty tuples and arrays have no inner tokens.
                if spans.open.ctxt().is_root() && invocation.contains(spans.open) {
                    inputs.insert(spans.open.lo() - invocation.lo());
                }
                collect(nested, invocation, inputs);
            }
            AttrTokenTree::AttrsTarget(target) => {
                collect(&target.tokens.to_attr_token_stream(), invocation, inputs);
            }
            _ => {}
        }
    }
}

// Only an enclosing repetition can supply the identity of this instance.
// An attributed block around the entire repetition belongs to every copy.
enum Repetition {
    Local(Span),
    Unknown,
}

impl Expansions {
    pub(super) fn invocation(&mut self, span: Span) {
        if span.ctxt().is_root() {
            self.roots.insert(span.lo(), span);
        } else {
            self.nested.entry(span.ctxt()).or_default().push(span);
        }
    }

    fn repetition(&mut self, tcx: TyCtxt<'_>, span: Span) -> Option<Repetition> {
        for site in call_chain(span).take_while(|s| s.from_expansion()) {
            let Some(def) = site.ctxt().outer_expn_data().macro_def_id else {
                return Some(Repetition::Unknown);
            };
            let Some(hir::Node::Item(item)) = tcx.hir_get_if_local(def) else {
                return Some(Repetition::Unknown);
            };
            let hir::ItemKind::Macro(_, definition, _) = item.kind else {
                return Some(Repetition::Unknown);
            };
            if !definition.macro_rules || !definition.body.dspan.entire().contains(site) {
                return Some(Repetition::Unknown);
            }
            let groups = self.repetitions.entry(def).or_insert_with(|| {
                let mut groups = Vec::new();
                repetitions(&definition.body.tokens, &mut groups);
                groups
            });
            if let Some(group) = groups.iter().rev().find(|group| group.contains(site)) {
                return Some(Repetition::Local(*group));
            }
        }
        None
    }
}

// rustc already grouped these tokens. No macro matching is needed.
fn repetitions(tokens: &TokenStream, groups: &mut Vec<Span>) {
    let mut dollar = false;
    for token in tokens.iter() {
        if let TokenTree::Delimited(span, _, delimiter, inner) = token {
            if dollar && *delimiter == Delimiter::Parenthesis {
                groups.push(span.entire());
            }
            repetitions(inner, groups);
        }
        dollar = matches!(token, TokenTree::Token(t, _) if t.kind == TokenKind::Dollar);
    }
}

pub(super) fn call_chain(span: Span) -> impl Iterator<Item = Span> {
    std::iter::successors(Some(span), |s| {
        s.from_expansion()
            .then(|| s.ctxt().outer_expn_data().call_site)
    })
}

// A computed argument such as `$n + 1` shares its template span across
// repetitions. The outermost expression substituted for `$n` still points
// into the invocation. An argument selected by cfg can vary within one call.
struct Substitutions<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    invocation: Span,
    call: &'tcx hir::Expr<'tcx>,
    roots: &'a BTreeMap<BytePos, Span>,
    projects: bool,
    direct: BTreeSet<BytePos>,
    uncertain: BTreeSet<BytePos>,
}

impl<'tcx> Visitor<'tcx> for Substitutions<'_, 'tcx> {
    type NestedFilter = rustc_middle::hir::nested_filter::OnlyBodies;
    fn maybe_tcx(&mut self) -> Self::MaybeTyCtxt {
        self.tcx
    }

    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        let site = expr.span.source_callsite();
        if !self.invocation.contains(site) || self.invocation.source_equal(site) {
            intravisit::walk_expr(self, expr);
            return;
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
        let conditional = std::iter::once(expr.hir_id)
            .chain(self.tcx.hir_parent_id_iter(expr.hir_id))
            .take_while(|&node| node != self.call.hir_id)
            .any(|node| hir::find_attr!(self.tcx.hir_attrs(node), CfgTrace(..) | CfgAttrTrace));
        if self.projects || conditional {
            self.uncertain.insert(offset);
        } else {
            self.direct.insert(offset);
        }
    }
}

impl Expansions {
    fn substitutions<'tcx>(
        &self,
        tcx: TyCtxt<'tcx>,
        invocation: Span,
        call: &'tcx hir::Expr<'tcx>,
    ) -> Substitutions<'_, 'tcx> {
        let mut inputs = Substitutions {
            tcx,
            invocation,
            call,
            roots: &self.roots,
            projects: self
                .nested
                .get(&call.span.ctxt())
                .is_some_and(|sites| sites.iter().any(|site| call.span.contains(*site))),
            direct: BTreeSet::new(),
            uncertain: BTreeSet::new(),
        };
        intravisit::walk_expr(&mut inputs, call);
        inputs
    }

    // The first HIR node emitted by a macro need not use its inputs.
    // Group its direct calls in this unit only, independently of order.
    pub(crate) fn output(&mut self, tcx: TyCtxt<'_>, id: HirId, kind: &str) {
        let call = match kind {
            "call" => tcx.parent_hir_id(id),
            "method" => id,
            _ => return,
        };
        let hir::Node::Expr(expr) = tcx.hir_node(call) else {
            return;
        };
        // Transparent macros can forward a whole call at its original span.
        let mut indirect = self
            .nested
            .get(&expr.span.ctxt())
            .is_some_and(|sites| sites.iter().any(|site| site.contains(expr.span)));
        let mut path = DefaultHasher::new();
        let mut inputs = None;
        for span in call_chain(expr.span).take_while(|s| s.from_expansion()) {
            let expn = span.ctxt().outer_expn();
            if !expn.expn_data().call_site.from_expansion() {
                break;
            }
            let loc = tcx.sess.source_map().lookup_byte_offset(span.lo());
            (loc.sf.src_hash, loc.pos).hash(&mut path);
            indirect |= std::iter::once(call)
                .chain(tcx.hir_parent_id_iter(call))
                .any(|node| {
                    hir::find_attr!(tcx.hir_attrs(node), CfgTrace(..) | CfgAttrTrace)
                        && emitted_by(tcx.hir_span_with_body(node), expn)
                });
            let direct = inputs.get_or_insert_with(|| {
                self.substitutions(tcx, expr.span.source_callsite(), expr)
                    .direct
            });
            if direct.is_empty() {
                break;
            }
            let positions = if indirect {
                self.indirect
                    .entry(expn)
                    .or_default()
                    .entry(path.finish())
                    .or_default()
            } else {
                self.outputs.entry(expn).or_default()
            };
            positions.extend(direct.iter().copied());
            indirect = true;
        }
    }

    // An indirect input identifies an invocation only if each unit saw
    // the same forwarding paths. Keep the direct identity independently.
    pub(super) fn forwarded(&self, expn: ExpnId, mut hash: DefaultHasher) -> Option<(u64, u64)> {
        let groups = self.indirect.get(&expn)?;
        let mut paths = DefaultHasher::new();
        for path in groups.keys() {
            path.hash(&mut paths);
        }
        groups
            .values()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>()
            .hash(&mut hash);
        Some((paths.finish(), hash.finish()))
    }

    pub(super) fn identify(
        &mut self,
        tcx: TyCtxt<'_>,
        id: HirId,
        site: Span,
        output: Option<ExpnId>,
        hash: &mut DefaultHasher,
    ) -> Option<(BTreeSet<BytePos>, Option<ExpnId>)> {
        let repetition = self.repetition(tcx, site)?;
        let invocation = site.source_callsite();
        let call = match tcx.hir_node(id) {
            hir::Node::Expr(expr)
                if matches!(
                    expr.kind,
                    hir::ExprKind::MethodCall(..) | hir::ExprKind::Call(..)
                ) =>
            {
                Some(expr)
            }
            _ if let hir::Node::Expr(parent) = tcx.parent_hir_node(id)
                && let hir::ExprKind::Call(callee, _) = parent.kind
                && callee.hir_id == id =>
            {
                Some(parent)
            }
            _ => None,
        };
        let mut anchor = None;
        let mut unmatched = false;
        // Use only a uniquely matched set of inputs. One span can describe
        // several active copies. AST and HIR order need not correspond.
        for node in std::iter::once(id).chain(tcx.hir_parent_id_iter(id)) {
            let hir::Node::Expr(expr) = tcx.hir_node(node) else {
                continue;
            };
            if tcx.hir_attrs(node).is_empty()
                || !expr.span.source_callsite().source_equal(invocation)
                || output.is_some_and(|expn| emitted_by(expr.span, expn))
            {
                continue;
            }
            match repetition {
                Repetition::Local(range) if !range.contains(expr.span) => continue,
                // An imported definition may wrap another repetition.
                Repetition::Unknown if !call.is_some_and(|c| c.hir_id == node) => continue,
                _ => {}
            }
            let Some(groups) = self.groups.get(&expr.span.with_parent(None)) else {
                continue;
            };
            let matched = if let Some(&cached) = self.matched.get(&node) {
                cached
            } else {
                let matched = if let [only] = groups.inputs.as_slice() {
                    Some(fingerprint(only))
                } else {
                    let mut inputs = self.substitutions(tcx, invocation, expr);
                    inputs.direct.extend(inputs.uncertain);
                    groups.unique(&inputs.direct)
                };
                self.matched.insert(node, matched);
                matched
            };
            // A closer attribute may retain only a common prefix.
            // Prefer the outermost match inside this same repetition.
            if let Some(group) = matched {
                anchor = Some((node, group));
            } else {
                unmatched = true;
            }
        }
        if let Some((node, group)) = anchor {
            group.hash(hash);
            if let Some(expn) = output {
                self.outputs.get(&expn).hash(hash);
            } else if let Some(call) = call
                && call.hir_id != node
            {
                self.substitutions(tcx, invocation, call).direct.hash(hash);
            }
            return None;
        }
        if unmatched {
            self.ambiguous.insert(hash.finish());
            return None;
        }
        if let Some(expn) = output {
            self.outputs.get(&expn).hash(hash);
            return None;
        }

        // Forwarding can erase all attributed tokens. Conditional inputs
        // may then corroborate a count but cannot identify another copy.
        // A constant output can share an expansion with a sibling that
        // retained an argument. Do not cross a local repetition boundary.
        let mut enclosing = None;
        if let Repetition::Local(range) = repetition
            && let Some(parent) = call_chain(site)
                .take_while(|s| s.from_expansion())
                .find(|s| {
                    !range.contains(*s) && range.contains(s.ctxt().outer_expn_data().call_site)
                })
        {
            let expn = parent.ctxt().outer_expn();
            self.outputs.get(&expn).hash(hash);
            enclosing = Some(expn);
        }
        let inputs = self.substitutions(tcx, invocation, call?);
        fingerprint(&inputs.direct).hash(hash);
        Some((inputs.uncertain, enclosing))
    }
}

pub(super) fn emitted_by(span: Span, expn: ExpnId) -> bool {
    call_chain(span).any(|s| s.from_expansion() && s.ctxt().outer_expn() == expn)
}
