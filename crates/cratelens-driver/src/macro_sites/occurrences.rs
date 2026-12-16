use super::substitutions::{self, Substitutions, call_chain, emitted_by, input_node};
use super::templates::{Parameter, Templates, fingerprint};
use rustc_hir::{self as hir, HirId, def_id::LocalDefId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, ExpnId, Span, SyntaxContext};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

// Either all conditions use one input, or they form one ordered path.
// A discarded candidate cannot be restored by a later sibling.
struct BranchInputs {
    last: (HirId, HirId),
    unique: Option<u64>,
    path: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Expansions {
    pub(crate) ambiguous: BTreeSet<u64>,
    outputs: HashMap<ExpnId, BTreeSet<BytePos>>,
    pub(super) conditional: HashMap<ExpnId, BTreeSet<BytePos>>,
    indirect: HashMap<ExpnId, BTreeMap<u64, BTreeSet<BytePos>>>,
    roots: BTreeMap<BytePos, Span>,
    nested: HashMap<SyntaxContext, Vec<Span>>,
    matched: HashMap<HirId, Option<u64>>,
    pub(super) conditions: HashMap<HirId, (u64, bool)>,
    markers: HashMap<ExpnId, BranchInputs>,
    pub(super) templates: Templates,
    pub(super) siblings: HashMap<HirId, super::siblings::Siblings>,
    parameters: HashMap<LocalDefId, Vec<Parameter<LocalDefId>>>,
}

impl Expansions {
    pub(crate) fn expanded(
        &mut self,
        krate: &rustc_ast::ast::Crate,
        resolver: &rustc_middle::middle::resolve::ResolverAstLowering<'_>,
    ) {
        rustc_ast::visit::Visitor::visit_crate(&mut self.templates, krate);
        for (node, params) in self.templates.parameters.drain(..) {
            if let Some(owner) = resolver.owners.get(&node) {
                // Lowering reuses each impl Trait node's definition for its
                // synthetic parameter, including associated constraints.
                self.parameters.insert(
                    owner.def_id,
                    params
                        .into_iter()
                        .map(|p| Parameter {
                            site: p.site,
                            bindings: p.bindings,
                            impl_traits: p
                                .impl_traits
                                .into_iter()
                                .filter_map(|n| owner.node_id_to_def_id.get(&n).copied())
                                .collect(),
                        })
                        .collect(),
                );
            }
        }
    }

    // Both the name and type may be interpolated. Only the expanded
    // parameter itself reliably identifies the original template.
    // Pair the surviving inputs within this owner and compilation.
    pub(crate) fn parameters(&mut self, tcx: TyCtxt<'_>) -> HashMap<HirId, Option<Span>> {
        let mut result = HashMap::new();
        for (&def, params) in &mut self.parameters {
            if let Some(decl) = tcx.hir_node_by_def_id(def).fn_decl() {
                if decl.inputs.len() != params.len() {
                    params.clear();
                }
                for (index, ty) in decl.inputs.iter().enumerate() {
                    result.insert(ty.hir_id, params.get(index).map(|p| p.site));
                }
            }
        }
        result
    }

    // A default type or bare function parameter can share its entire
    // spelling with another position. Keep each receiving site on the path.
    pub(super) fn type_positions(
        &self,
        tcx: TyCtxt<'_>,
        mut id: HirId,
        mut record: impl FnMut(Span),
    ) {
        let owner = id.owner;
        let generics = tcx.hir_get_generics(owner.def_id);
        if self.templates.pointers.is_empty() && generics.is_none_or(|g| g.params.is_empty()) {
            return;
        }
        for (parent, node) in tcx
            .hir_parent_iter(id)
            .take_while(|(p, _)| p.owner == owner)
        {
            if let hir::Node::Ty(ty) = node
                && let hir::TyKind::FnPtr(ptr) = ty.kind
                && let Some(spans) = self.templates.pointers.get(&ty.span.with_parent(None))
                && spans.len() == ptr.decl.inputs.len()
                && let Some(i) = ptr.decl.inputs.iter().position(|input| input.hir_id == id)
                && ptr.decl.inputs[i].span.with_parent(None) == spans[i].0
            {
                record(spans[i].1);
                if let Some(Some(name)) = ptr.param_idents.get(i) {
                    record(name.span.source_callsite());
                }
            }
            // A generic default is parented directly by the item in HIR.
            if parent == owner.into()
                && let Some(generics) = generics
            {
                for param in generics.params {
                    if let hir::GenericParamKind::Type {
                        default: Some(ty), ..
                    } = param.kind
                        && ty.hir_id == id
                    {
                        record(param.name.ident().span.source_callsite());
                    }
                }
            }
            id = parent;
        }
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

    fn substitutions<'tcx>(
        &mut self,
        tcx: TyCtxt<'tcx>,
        invocation: Span,
        call: HirId,
    ) -> Substitutions<'_, 'tcx> {
        substitutions::collect(
            tcx,
            invocation,
            call,
            self.parameters
                .get(&call.owner.def_id)
                .map_or(&[], Vec::as_slice),
            &self.roots,
            &self.nested,
            &mut self.templates,
        )
    }

    // The first HIR node emitted by a macro need not use its inputs.
    // Group emitted references in this unit independently of order.
    pub(crate) fn outputs(&mut self, tcx: TyCtxt<'_>, ids: impl Iterator<Item = HirId>) {
        let mut seen = HashSet::new();
        for id in ids {
            if let Some(node) = input_node(tcx, id)
                && seen.insert(node)
            {
                self.output(tcx, node);
            }
        }
    }

    fn output(&mut self, tcx: TyCtxt<'_>, call: HirId) {
        let site = tcx.hir_span_with_body(call);
        // Transparent macros can forward a whole call at its original span.
        let mut indirect = self
            .nested
            .get(&site.ctxt())
            .is_some_and(|sites| sites.iter().any(|outer| outer.contains(site)));
        let mut path = DefaultHasher::new();
        let mut inputs = None;
        let mut projected = false;
        for span in call_chain(site).take_while(|s| s.from_expansion()) {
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
                    crate::compiler::conditional(tcx.hir_attrs(node))
                        && emitted_by(tcx.hir_span_with_body(node), expn)
                });
            let direct = inputs.get_or_insert_with(|| {
                self.substitutions(tcx, site.source_callsite(), call).direct
            });
            // This call supplies the same direct inputs along the whole chain.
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

    fn selector(&mut self, tcx: TyCtxt<'_>, site: Span) -> bool {
        site.from_expansion() && self.selected(tcx, site) && self.repetition(tcx, site).is_some()
    }

    // A conditional macro can expand to just a branch and an early return.
    // Record its input independently of any reference in the branch body.
    pub(crate) fn branches(&mut self, tcx: TyCtxt<'_>, ids: impl Iterator<Item = HirId>) {
        for id in ids {
            let expr = tcx.hir_expect_expr(id);
            let hir::ExprKind::If(cond, ..) = expr.kind else {
                continue;
            };
            // For debug_assert! the condition belongs to an inner assert!.
            let selector = call_chain(expr.span)
                .take_while(|s| s.from_expansion())
                .map(|s| s.ctxt().outer_expn())
                .find(|e| self.selector(tcx, e.expn_data().call_site));
            // The rule can select a different branch body in each build
            // even when the entire repetition survives.
            if selector.is_none() && self.repetition(tcx, expr.span).is_none() {
                continue;
            }
            let direct = self
                .substitutions(tcx, expr.span.source_callsite(), cond.hir_id)
                .direct;
            if direct.is_empty() {
                continue;
            }
            let witness = fingerprint(&direct);
            let selected = selector.is_some() || self.selected(tcx, expr.span);
            self.conditions.insert(cond.hir_id, (witness, selected));
            let Some(expn) = selector else { continue };
            let last = (id, cond.hir_id);
            self.markers
                .entry(expn)
                .and_modify(|m| {
                    // HIR visits the outer if first. Its input already
                    // includes subexpressions of the condition itself.
                    let (parent, condition) = m.last;
                    let ancestor = std::iter::once(id)
                        .chain(tcx.hir_parent_id_iter(id))
                        .take_while(|p| p.owner == id.owner)
                        .find(|&p| p == condition || p == parent);
                    if ancestor == Some(condition) {
                        return;
                    }
                    m.last = last;
                    m.unique = m
                        .unique
                        .filter(|&v| parent.owner == id.owner && v == witness);
                    m.path = m
                        .path
                        .filter(|_| ancestor.is_some())
                        .map(|p| fingerprint(&(p, witness)));
                })
                .or_insert(BranchInputs {
                    last,
                    unique: Some(witness),
                    path: Some(witness),
                });
        }
    }

    pub(super) fn identify(
        &mut self,
        tcx: TyCtxt<'_>,
        id: HirId,
        site: Span,
        output: Option<ExpnId>,
        hash: &mut DefaultHasher,
    ) -> Option<(u64, Option<ExpnId>)> {
        let (repetition, independent) = self.repetition(tcx, site)?;
        let invocation = site.source_callsite();
        let call = input_node(tcx, id);
        let mut anchor = None;
        let mut unmatched = false;
        // Match attributed tokens only where different copies can survive.
        // An optional sibling in a fixed block could otherwise identify a
        // group in one build alone and double the proposed allowance.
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
                || !self.selected(tcx, span)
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
                    let mut inputs = self.substitutions(tcx, invocation, expr.hir_id);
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
                && call != node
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
            let inputs = self.markers.get(&expn)?;
            return Some((inputs.unique.or(inputs.path)?, output));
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
        let call = call?;
        let selected = call_chain(site)
            .take_while(|s| s.from_expansion())
            .any(|s| self.selected(tcx, s));
        let mut inputs = self.substitutions(tcx, invocation, call);
        inputs.repeated_subject();
        inputs.uncertain.retain(|p| !inputs.direct.contains(p));
        fingerprint(&inputs.direct).hash(hash);
        // An optional argument can only distinguish separate repetitions
        // when some enclosing expansion can select different copies.
        // At a single repetition depth without a shared prefix, a direct
        // input already distinguishes iterations. A test-only field can
        // disappear without changing the surrounding construction.
        if independent && !inputs.direct.is_empty() {
            inputs.uncertain.clear();
        }
        selected.then(|| (fingerprint(&inputs.uncertain), enclosing))
    }
}
