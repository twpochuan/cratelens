use rustc_ast::ast::{self, MacroDef};
use rustc_ast::token::{Delimiter, TokenKind};
use rustc_ast::tokenstream::{
    AttrTokenStream, AttrTokenTree, LazyAttrTokenStream, TokenStream, TokenTree,
};
use rustc_ast::visit;
use rustc_hir::{self as hir, def::DefKind, def_id::DefId};
use rustc_metadata::creader::{CStore, LoadedMacro};
use rustc_middle::ty::TyCtxt;
use rustc_span::hygiene::{ExpnKind, MacroKind};
use rustc_span::{BytePos, Span, sym};
use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Default)]
pub(super) struct Templates {
    definitions: HashMap<DefId, Template>,
    pub(super) groups: HashMap<Span, Groups>,
    annotated: HashMap<BytePos, Span>,
}

impl Templates {
    fn remember(&mut self, span: Span, tokens: Option<&LazyAttrTokenStream>) {
        if !span.from_expansion() {
            return;
        }
        self.annotated.insert(span.lo(), span);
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
    repetitions: Vec<Span>,
    inputs: Vec<Span>,
    conditions: Vec<(Span, bool)>,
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
        if definition.macro_rules {
            self.collect(&definition.body.tokens);
        }
    }

    // The compiler can drop a cfg on an expanded invocation. Index only
    // the start of the annotated token tree, leaving statement boundaries
    // (including blocks without semicolons) to rustc.
    fn collect(&mut self, tokens: &TokenStream) {
        let mut previous = None;
        let mut guard = None;
        for token in tokens.iter() {
            if previous == Some(TokenKind::Pound)
                && let TokenTree::Delimited(_, _, Delimiter::Bracket, inner) = token
            {
                if gates(inner) {
                    *guard.get_or_insert(false) |= has_input(inner);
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
                    if previous == Some(TokenKind::Dollar) && *delimiter == Delimiter::Parenthesis {
                        self.repetitions.push(span.entire());
                    }
                    self.collect(inner);
                    previous = None;
                }
                TokenTree::Token(t, _) => {
                    if t.kind == TokenKind::Dollar {
                        self.inputs.push(t.span);
                    }
                    previous = Some(t.kind);
                }
            }
        }
    }

    pub(super) fn repetition(&self, span: Span) -> Option<Span> {
        self.repetitions
            .iter()
            .rev()
            .find(|group| group.contains(span))
            .copied()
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

fn has_input(tokens: &TokenStream) -> bool {
    tokens.iter().any(|tree| match tree {
        TokenTree::Token(t, _) => t.kind == TokenKind::Dollar,
        TokenTree::Delimited(_, _, _, inner) => has_input(inner),
    })
}

// A lint selected by cfg_attr has no effect on whether a call exists.
fn gates(tokens: &TokenStream) -> bool {
    let mut items = tokens.iter();
    match (items.next(), items.next()) {
        // An attribute supplied by the caller may itself be a cfg.
        (Some(TokenTree::Token(name, _)), _) if name.kind == TokenKind::Dollar => true,
        (Some(TokenTree::Token(name, _)), Some(TokenTree::Delimited(_, _, _, args))) => {
            name.is_ident_named(sym::cfg) || name.is_ident_named(sym::cfg_attr) && has_cfg(args)
        }
        _ => false,
    }
}

fn has_cfg(args: &TokenStream) -> bool {
    // Each attribute follows a top-level comma. A predicate (even a
    // metavariable called `$cfg`) cannot by itself remove the site.
    let mut items = args.iter();
    while let Some(token) = items.next() {
        if matches!(token, TokenTree::Token(t, _) if t.kind == TokenKind::Comma)
            && let Some(TokenTree::Token(name, _)) = items.next()
        {
            if name.kind == TokenKind::Dollar {
                return true;
            }
            if (name.is_ident_named(sym::cfg) || name.is_ident_named(sym::cfg_attr))
                && let Some(TokenTree::Delimited(_, _, _, inner)) = items.next()
                && (name.is_ident_named(sym::cfg) || has_cfg(inner))
            {
                return true;
            }
        }
    }
    false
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

pub(super) fn fingerprint(inputs: &BTreeSet<BytePos>) -> u64 {
    let mut hash = DefaultHasher::new();
    inputs.hash(&mut hash);
    hash.finish()
}

// An attributed expression can keep both inputs of pick!($a, $b) even
// when lowering retains just one. Record positions, never token values.
impl<'a> visit::Visitor<'a> for Templates {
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
