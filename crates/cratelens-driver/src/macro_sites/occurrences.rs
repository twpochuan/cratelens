use super::templates::{Templates, fingerprint};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{self as hir, HirId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, ExpnId, Span, SyntaxContext};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
pub(crate) struct Expansions {
    pub(crate) ambiguous: BTreeSet<u64>,
    outputs: HashMap<ExpnId, BTreeSet<BytePos>>,
    pub(super) conditional: HashMap<ExpnId, BTreeSet<BytePos>>,
    indirect: HashMap<ExpnId, BTreeMap<u64, BTreeSet<BytePos>>>,
    roots: BTreeMap<BytePos, Span>,
    nested: HashMap<SyntaxContext, Vec<Span>>,
    matched: HashMap<HirId, Option<u64>>,
    templates: Templates,
}

impl Expansions {
    pub(crate) fn expanded(&mut self, krate: &rustc_ast::ast::Crate) {
        rustc_ast::visit::Visitor::visit_crate(&mut self.templates, krate);
    }

    pub(crate) fn guards(&mut self, spans: HashMap<BytePos, Span>) {
        self.templates.annotated = spans;
    }

    pub(super) fn invocation(&mut self, span: Span) {
        if span.ctxt().is_root() {
            self.roots.insert(span.lo(), span);
        } else {
            self.nested.entry(span.ctxt()).or_default().push(span);
        }
    }

    // A surrounding invocation such as select!(arm, call!()) can also
    // decide which copy survives. A macro cannot select itself.
    fn selected(&mut self, tcx: TyCtxt<'_>, site: Span) -> bool {
        self.templates
            .at(tcx, site)
            .is_some_and(|t| t.selects_iteration(site))
            || self.nested.get(&site.ctxt()).is_some_and(|sites| {
                sites
                    .iter()
                    .any(|s| s.contains(site) && !s.source_equal(site))
            })
    }

    // Only an enclosing repetition can supply the identity of this instance.
    fn repetition(&mut self, tcx: TyCtxt<'_>, span: Span) -> Option<(Span, bool)> {
        call_chain(span)
            .take_while(|s| s.from_expansion())
            .find_map(|site| {
                let template = self.templates.at(tcx, site)?;
                let (group, independent) = template.repetition(site)?;
                let info = site.ctxt().outer_expn_data();
                let local = info.macro_def_id.is_some_and(|id| id.is_local());
                Some((
                    group,
                    independent && local && info.call_site.ctxt().is_root(),
                ))
            })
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
    guarded: Vec<Span>,
    direct: BTreeSet<BytePos>,
    uncertain: BTreeSet<BytePos>,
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
            .take_while(|&node| node != self.call.hir_id)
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

impl Expansions {
    fn substitutions<'tcx>(
        &mut self,
        tcx: TyCtxt<'tcx>,
        invocation: Span,
        call: &'tcx hir::Expr<'tcx>,
    ) -> Substitutions<'_, 'tcx> {
        let mut inputs = Substitutions {
            tcx,
            invocation,
            call,
            roots: &self.roots,
            projects: false,
            guarded: Vec::new(),
            direct: BTreeSet::new(),
            uncertain: BTreeSet::new(),
        };
        if let Some(sites) = self.nested.get(&call.span.ctxt())
            && let Some(template) = self.templates.at(tcx, call.span)
        {
            for &site in sites.iter().filter(|s| call.span.contains(**s)) {
                if template.guarded(call.span, site) {
                    inputs.guarded.push(site);
                } else if template.projects(site) {
                    inputs.projects = true;
                }
            }
        }
        intravisit::walk_expr(&mut inputs, call);
        inputs.uncertain.retain(|p| !inputs.direct.contains(p));
        inputs
    }

    // The first HIR node emitted by a macro need not use its inputs.
    // Group calls and constructions in this unit independently of order.
    pub(crate) fn output(&mut self, tcx: TyCtxt<'_>, id: HirId, kind: &str) {
        let call = match kind {
            "call" => tcx.parent_hir_id(id),
            "method" | "construct" => id,
            _ => return,
        };
        let hir::Node::Expr(expr) = tcx.hir_node(call) else {
            return;
        };
        if kind == "construct" && !matches!(expr.kind, hir::ExprKind::Struct(..)) {
            return;
        }
        // Transparent macros can forward a whole call at its original span.
        let mut indirect = self
            .nested
            .get(&expr.span.ctxt())
            .is_some_and(|sites| sites.iter().any(|site| site.contains(expr.span)));
        let mut path = DefaultHasher::new();
        let mut inputs = None;
        let mut projected = false;
        for span in call_chain(expr.span).take_while(|s| s.from_expansion()) {
            let expn = span.ctxt().outer_expn();
            let caller = expn.expn_data().call_site;
            if !caller.from_expansion() {
                break;
            }
            // A nested conditional repetition can expose different inputs
            // of the same parent. Do not use those inputs as its identity.
            projected |= self
                .templates
                .at(tcx, span)
                .is_some_and(|t| t.selects_iteration(span));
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
            if projected {
                if self.selected(tcx, caller) {
                    self.conditional
                        .entry(expn)
                        .or_default()
                        .extend(direct.iter().copied());
                }
                continue;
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

    // Keep paths separate. A conditional sibling can disappear without
    // invalidating the inputs forwarded by an unconditional invocation.
    pub(super) fn forwarded(&self, expn: ExpnId) -> Vec<(u64, u64)> {
        self.indirect
            .get(&expn)
            .into_iter()
            .flatten()
            .map(|(&path, inputs)| (path, fingerprint(inputs)))
            .collect()
    }

    pub(super) fn identify(
        &mut self,
        tcx: TyCtxt<'_>,
        id: HirId,
        site: Span,
        output: Option<ExpnId>,
        hash: &mut DefaultHasher,
    ) -> Option<(BTreeSet<BytePos>, Option<ExpnId>)> {
        let (repetition, independent) = self.repetition(tcx, site)?;
        let invocation = site.source_callsite();
        let call = match tcx.hir_node(id) {
            hir::Node::Expr(expr)
                if matches!(
                    expr.kind,
                    hir::ExprKind::MethodCall(..)
                        | hir::ExprKind::Call(..)
                        | hir::ExprKind::Struct(..)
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
            let (span, expr) = match tcx.hir_node(node) {
                hir::Node::Expr(expr) => (expr.span, expr),
                hir::Node::LetStmt(local) if let Some(init) = local.init => (local.span, init),
                _ => continue,
            };
            if tcx.hir_attrs(node).is_empty()
                || !span.source_callsite().source_equal(invocation)
                || output.is_some_and(|expn| emitted_by(span, expn))
                || !repetition.contains(span)
            {
                continue;
            }
            let key = span.with_parent(None);
            let Some(groups) = self.templates.groups.get(&key) else {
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
                    let offsets = inputs.direct;
                    self.templates.groups[&key].unique(&offsets)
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
        // A lint can retain attributed tokens without governing whether
        // the call exists. A missing match alone does not imply ambiguity.
        let selected = call_chain(site)
            .take_while(|s| s.from_expansion())
            .any(|s| self.selected(tcx, s));
        if unmatched && selected {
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

        if let Some(parent) = call_chain(site)
            .take_while(|s| s.from_expansion())
            .find(|s| {
                !repetition.contains(*s)
                    && repetition.contains(s.ctxt().outer_expn_data().call_site)
            })
        {
            let expn = parent.ctxt().outer_expn();
            self.outputs.get(&expn).hash(hash);
            enclosing = Some(expn);
        }
        let mut inputs = self.substitutions(tcx, invocation, call?);
        fingerprint(&inputs.direct).hash(hash);
        // An optional argument can only distinguish separate repetitions
        // when some enclosing expansion can select different copies.
        // At a single repetition depth without a shared prefix, a direct
        // input already distinguishes iterations. A test-only field can
        // disappear without changing the surrounding construction.
        if independent && !inputs.direct.is_empty() {
            inputs.uncertain.clear();
        }
        selected.then_some((inputs.uncertain, enclosing))
    }
}

pub(super) fn emitted_by(span: Span, expn: ExpnId) -> bool {
    call_chain(span).any(|s| s.from_expansion() && s.ctxt().outer_expn() == expn)
}
