use super::conditions;
use rustc_ast::ast::{self, MacroDef};
use rustc_ast::token::{Delimiter, TokenKind};
use rustc_ast::tokenstream::{AttrTokenStream, AttrTokenTree, LazyAttrTokenStream, TokenTree};
use rustc_ast::visit;
use rustc_hir::{self as hir, def::DefKind, def_id::DefId};
use rustc_metadata::creader::{CStore, LoadedMacro};
use rustc_middle::ty::TyCtxt;
use rustc_span::hygiene::{ExpnKind, MacroKind};
use rustc_span::{BytePos, Span};
use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
pub(super) struct Templates {
    definitions: HashMap<DefId, Template>,
    blocks: HashMap<hir::HirId, HashMap<hir::HirId, u64>>,
    pub(super) parameters: Vec<(ast::NodeId, Vec<Parameter<ast::NodeId>>)>,
    pub(super) pointers: HashMap<Span, Vec<(Span, Span)>>,
    pub(super) groups: HashMap<Span, Groups>,
    pub(super) annotated: HashMap<BytePos, Span>,
}

impl Templates {
    fn remember(&mut self, span: Span, tokens: Option<&LazyAttrTokenStream>) {
        if !span.from_expansion() {
            return;
        }
        if let Some(tokens) = tokens {
            let mut inputs = BTreeSet::new();
            collect(
                &tokens.to_attr_token_stream(),
                span.source_callsite(),
                &mut inputs,
            );
            if !inputs.is_empty() {
                self.groups
                    .entry(span.with_parent(None))
                    .or_default()
                    .insert(inputs);
            }
        }
    }

    // Two written guards can receive a caller expression even without
    // repetition. Only repeated guards can select different iterations.
    pub(super) fn repeated_guard(&mut self, tcx: TyCtxt<'_>, attr: Span) -> bool {
        attr.from_expansion()
            && self
                .at(tcx, attr)
                .is_some_and(|t| t.repetition(attr).is_some() && t.can_remove(attr))
    }

    // Two unconditional blocks from one repetition may resolve the same
    // call through different conditional imports. Their relative positions
    // can disprove a match. They cannot establish an additional occurrence.
    pub(super) fn block_position(&mut self, tcx: TyCtxt<'_>, id: hir::HirId) -> Option<u64> {
        let hir::Node::Expr(expr) = tcx.hir_node(id) else {
            return None;
        };
        if !matches!(expr.kind, hir::ExprKind::Block(..)) || !expr.span.from_expansion() {
            return None;
        }
        let parent = match tcx.parent_hir_node(id) {
            hir::Node::Stmt(stmt) => tcx.parent_hir_node(stmt.hir_id),
            parent => parent,
        };
        let hir::Node::Block(block) = parent else {
            return None;
        };
        if block.span.ctxt() != expr.span.ctxt() || block.stmts.is_empty() {
            return None;
        }
        let template = self.at(tcx, expr.span)?;
        template.repetition(expr.span)?;
        if template.selects_iteration(expr.span) {
            return None;
        }
        let positions = self.blocks.entry(block.hir_id).or_insert_with(|| {
            let mut groups = HashMap::<Span, Vec<_>>::new();
            let exprs = block.stmts.iter().filter_map(|s| match s.kind {
                hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) => Some(e),
                _ => None,
            });
            for e in exprs.chain(block.expr) {
                if matches!(e.kind, hir::ExprKind::Block(..)) {
                    groups
                        .entry(e.span.with_parent(None))
                        .or_default()
                        .push(e.hir_id);
                }
            }
            groups
                .into_values()
                .filter(|ids| ids.len() > 1)
                .flat_map(|ids| ids.into_iter().zip(0..))
                .collect()
        });
        positions.get(&id).copied()
    }

    pub(super) fn at(&mut self, tcx: TyCtxt<'_>, span: Span) -> Option<&Template> {
        let info = span.ctxt().outer_expn_data();
        if !matches!(info.kind, ExpnKind::Macro(MacroKind::Bang, _)) {
            return None;
        }
        let id = info.macro_def_id?;
        Some(self.definitions.entry(id).or_insert_with(|| {
            let mut body = Template::load(tcx, id);
            // Let rustc supply the extent of a surviving node, even
            // when the guarded invocation is inside a block or initializer.
            for (start, _) in &mut body.conditions {
                if let Some(statement) = self.annotated.get(&start.lo()) {
                    *start = *statement;
                }
            }
            body
        }))
    }
}

#[derive(Default)]
pub(super) struct Template {
    repetitions: Vec<(Span, bool)>,
    inputs: Vec<Span>,
    conditions: Vec<(Span, bool)>,
    gates: Vec<Span>,
}

impl Template {
    fn load(tcx: TyCtxt<'_>, id: DefId) -> Self {
        let mut template = Self::default();
        if id.is_local() {
            if let Some(hir::Node::Item(item)) = tcx.hir_get_if_local(id)
                && let hir::ItemKind::Macro(_, definition, _) = item.kind
            {
                template.index(definition);
            }
        } else if matches!(tcx.def_kind(id), DefKind::Macro(k) if k.contains(hir::def::MacroKinds::BANG))
            && !CStore::from_tcx(tcx)
                .all_proc_macro_def_ids(tcx)
                .any(|p| p == id)
            && let LoadedMacro::MacroDef { def, .. } =
                CStore::from_tcx(tcx).load_macro_untracked(tcx, id)
        {
            template.index(&def);
        }
        template
    }

    fn index(&mut self, definition: &MacroDef) {
        if !definition.macro_rules {
            return;
        }
        // Only a top-level semicolon separates macro arms. An unrelated
        // arm with a fixed prefix should not obscure this arm's inputs.
        let body = definition.body.tokens.iter().collect::<Vec<_>>();
        for arm in body.split(|t| matches!(t, TokenTree::Token(t, _) if t.kind == TokenKind::Semi))
        {
            let start = self.repetitions.len();
            let shared = self.collect(arm.iter().copied(), false);
            if !shared
                && !definition.body.dspan.entire().from_expansion()
                && let [
                    TokenTree::Delimited(..),
                    TokenTree::Token(arrow, _),
                    TokenTree::Delimited(..),
                ] = arm
                && arrow.kind == TokenKind::FatArrow
            {
                for (_, independent) in &mut self.repetitions[start..] {
                    *independent = true;
                }
            }
        }
    }

    // The compiler can drop a cfg on an expanded invocation. Index only
    // the start of the annotated token tree, leaving statement boundaries
    // (including blocks without semicolons) to rustc.
    fn collect<'a>(&mut self, tokens: impl Iterator<Item = &'a TokenTree>, repeated: bool) -> bool {
        let mut shared = false;
        let mut previous = None;
        let mut guard = None;
        for token in tokens {
            if previous == Some(TokenKind::Pound)
                && let TokenTree::Delimited(_, _, Delimiter::Bracket, inner) = token
            {
                let variable = conditions::has_input(inner);
                shared |= !repeated && variable;
                if conditions::gates(inner, &mut self.gates) {
                    *guard.get_or_insert(false) |= variable;
                }
                previous = None;
                continue;
            }
            if !matches!(token, TokenTree::Token(t, _) if t.kind == TokenKind::Pound)
                && let Some(variable) = guard.take()
            {
                self.conditions.push((token.span(), variable));
            }
            match token {
                TokenTree::Delimited(span, _, delimiter, inner) => {
                    let group =
                        previous == Some(TokenKind::Dollar) && *delimiter == Delimiter::Parenthesis;
                    if group {
                        shared |= repeated;
                        self.repetitions.push((span.entire(), false));
                    }
                    shared |= self.collect(inner.iter(), repeated || group);
                    previous = None;
                }
                TokenTree::Token(t, _) => {
                    shared |= !repeated && previous == Some(TokenKind::Dollar);
                    if t.kind == TokenKind::Dollar {
                        self.inputs.push(t.span);
                    }
                    previous = Some(t.kind);
                }
            }
        }
        shared
    }

    pub(super) fn repetition(&self, span: Span) -> Option<(Span, bool)> {
        self.repetitions
            .iter()
            .rev()
            .find(|(group, _)| group.contains(span))
            .copied()
    }

    // A sibling attribute can select a lint on this same statement.
    pub(super) fn can_remove(&self, attr: Span) -> bool {
        self.gates.iter().any(|&site| attr.contains(site))
    }

    pub(super) fn guarded(&self, outer: Span, call: Span) -> bool {
        self.conditions.iter().any(|(scope, _)| {
            outer.contains(*scope)
                && !outer.source_equal(*scope)
                && (scope.lo() == call.lo() || scope.contains(call))
        })
    }

    pub(super) fn projects(&self, call: Span) -> bool {
        self.inputs.iter().any(|site| call.contains(*site))
    }

    // A fixed predicate affects the entire path together. Only a
    // substitution can select different iterations of one repetition.
    pub(super) fn selects_iteration(&self, site: Span) -> bool {
        self.conditions.iter().any(|&(scope, variable)| {
            variable
                && (scope.lo() == site.lo() || scope.contains(site))
                && self.repetition(scope).is_some()
        })
    }
}

#[derive(Default)]
pub(super) struct Groups {
    pub(super) inputs: Vec<BTreeSet<BytePos>>,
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
    pub(super) fn unique(&self, offsets: &BTreeSet<BytePos>) -> Option<u64> {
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

pub(super) fn fingerprint<T: Hash>(inputs: &BTreeSet<T>) -> u64 {
    let mut hash = DefaultHasher::new();
    inputs.hash(&mut hash);
    hash.finish()
}

// Read bindings before async lowering moves a destructured pattern
// into the body. A required trait method has no body to inspect.
pub(super) struct Parameter<Id> {
    pub site: Span,
    pub bindings: Vec<Span>,
    pub impl_traits: Vec<Id>,
}

fn parameter(p: &ast::Param) -> Parameter<ast::NodeId> {
    use visit::Visitor;
    let mut input = Parameter {
        site: p.span,
        bindings: Vec::new(),
        impl_traits: Vec::new(),
    };
    conditions::parameter_sources(&p.attrs, &mut input.bindings);
    input.visit_pat(&p.pat);
    input.visit_ty(&p.ty);
    input
}

impl<'a> visit::Visitor<'a> for Parameter<ast::NodeId> {
    // A nested function pointer or const expression owns its own bindings.
    fn visit_param(&mut self, _: &'a ast::Param) {}
    fn visit_expr(&mut self, _: &'a ast::Expr) {}

    fn visit_pat(&mut self, pat: &'a ast::Pat) {
        self.bindings.push(match &pat.kind {
            ast::PatKind::Ident(_, name, _) => name.span,
            _ => pat.span,
        });
        visit::walk_pat(self, pat);
    }

    fn visit_pat_field(&mut self, field: &'a ast::PatField) {
        // A selected field can disappear while the parameter remains.
        if !conditions::conditional(&field.attrs) {
            self.bindings.push(field.ident.span);
            visit::walk_pat_field(self, field);
        }
    }

    fn visit_ty(&mut self, ty: &'a ast::Ty) {
        if let ast::TyKind::ImplTrait(id, _) = ty.kind {
            self.impl_traits.push(id);
        }
        visit::walk_ty(self, ty);
    }
}

// HIR represents the trailing C variadic marker as a flag.
fn fixed_inputs(decl: &ast::FnDecl) -> &[ast::Param] {
    &decl.inputs[..decl.inputs.len() - usize::from(decl.c_variadic())]
}

// An attributed expression can keep both inputs of pick!($a, $b) even
// when lowering retains just one. Record positions, never token values.
impl<'a> visit::Visitor<'a> for Templates {
    fn visit_fn(&mut self, fk: visit::FnKind<'a>, _: &ast::AttrVec, _: Span, id: ast::NodeId) {
        if let visit::FnKind::Fn(_, _, func) = &fk {
            let inputs = fixed_inputs(&func.sig.decl);
            if inputs
                .iter()
                .any(|p| p.span.from_expansion() || p.ty.span.from_expansion())
            {
                self.parameters
                    .push((id, inputs.iter().map(parameter).collect()));
            }
        }
        visit::walk_fn(self, fk);
    }

    fn visit_ty(&mut self, ty: &'a ast::Ty) {
        if let ast::TyKind::FnPtr(ptr) = &ty.kind
            && ty.span.from_expansion()
        {
            // Keep the expansion context. Conflicting copies at the same
            // site cannot establish a unique input template.
            let spans: Vec<_> = fixed_inputs(&ptr.decl)
                .iter()
                .map(|p| (p.ty.span.with_parent(None), p.span))
                .collect();
            self.pointers
                .entry(ty.span.with_parent(None))
                .and_modify(|saved| {
                    if saved != &spans {
                        saved.clear();
                    }
                })
                .or_insert(spans);
        }
        visit::walk_ty(self, ty);
    }

    fn visit_local(&mut self, local: &'a ast::Local) {
        if !local.attrs.is_empty() {
            self.remember(local.span, local.tokens.as_ref());
        }
        visit::walk_local(self, local);
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if !expr.attrs.is_empty() {
            self.remember(expr.span, expr.tokens.as_ref());
        }
        visit::walk_expr(self, expr);
    }
}

fn collect(tokens: &AttrTokenStream, invocation: Span, inputs: &mut BTreeSet<BytePos>) {
    for tree in tokens.0.iter() {
        match tree {
            AttrTokenTree::Token(t, _) => {
                // For interpolated identifiers rustc keeps the argument's
                // span inside the token and the template span outside.
                let site = t.uninterpolate().span;
                if site.ctxt().is_root() && invocation.contains(site) {
                    inputs.insert(site.lo() - invocation.lo());
                }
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
        }
    }
}
