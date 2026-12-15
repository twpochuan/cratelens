use rustc_ast::ast::MacroDef;
use rustc_ast::token::{Delimiter, TokenKind};
use rustc_ast::tokenstream::{TokenStream, TokenTree};
use rustc_hir::{self as hir, def::DefKind, def_id::DefId};
use rustc_metadata::creader::{CStore, LoadedMacro};
use rustc_middle::ty::TyCtxt;
use rustc_span::hygiene::{ExpnKind, MacroKind};
use rustc_span::{BytePos, Span, sym};
use std::collections::HashMap;

#[derive(Default)]
pub(super) struct Templates(HashMap<DefId, Template>);

impl Templates {
    pub(super) fn at(&mut self, tcx: TyCtxt<'_>, span: Span) -> Option<&Template> {
        let info = span.ctxt().outer_expn_data();
        if !matches!(info.kind, ExpnKind::Macro(MacroKind::Bang, _)) {
            return None;
        }
        let id = info.macro_def_id?;
        Some(self.0.entry(id).or_insert_with(|| Template::load(tcx, id)))
    }
}

#[derive(Default)]
pub(super) struct Template {
    repetitions: Vec<Span>,
    inputs: Vec<Span>,
    conditions: HashMap<BytePos, bool>,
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
                self.conditions.insert(token.span().lo(), variable);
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

    pub(super) fn projects(&self, call: Span) -> bool {
        !self.conditions.contains_key(&call.lo())
            && self.inputs.iter().any(|site| call.contains(*site))
    }

    // A fixed predicate affects the entire path together. Only a
    // substitution can select different iterations of one repetition.
    pub(super) fn selects_iteration(&self, site: Span) -> bool {
        self.conditions.get(&site.lo()) == Some(&true) && self.repetition(site).is_some()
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
            && (name.is_ident_named(sym::cfg) || name.is_ident_named(sym::cfg_attr))
            && let Some(TokenTree::Delimited(_, _, _, inner)) = items.next()
            && (name.is_ident_named(sym::cfg) || has_cfg(inner))
        {
            return true;
        }
    }
    false
}
