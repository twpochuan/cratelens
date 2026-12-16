use rustc_ast::ast;
use rustc_ast::attr::data_structures::CfgEntry;
use rustc_ast::token::TokenKind;
use rustc_ast::tokenstream::{TokenStream, TokenTree};
use rustc_span::{Span, sym};
use std::hash::{Hash, Hasher};

pub(super) fn has_input(tokens: &TokenStream) -> bool {
    tokens.iter().any(|tree| match tree {
        TokenTree::Token(t, _) => t.kind == TokenKind::Dollar,
        TokenTree::Delimited(_, _, _, inner) => has_input(inner),
    })
}

// A lint selected by cfg_attr has no effect on whether a call exists.
pub(super) fn gates(tokens: &TokenStream, sites: &mut Vec<Span>) -> bool {
    let mut items = tokens.iter();
    match (items.next(), items.next()) {
        // An attribute supplied by the caller may itself be a cfg.
        (Some(TokenTree::Token(name, _)), _)
            if name.kind == TokenKind::Dollar || name.is_ident_named(sym::cfg) =>
        {
            sites.push(name.span);
            true
        }
        (Some(TokenTree::Token(name, _)), Some(TokenTree::Delimited(_, _, _, args))) => {
            name.is_ident_named(sym::cfg_attr) && has_cfg(args, sites)
        }
        _ => false,
    }
}

fn has_cfg(args: &TokenStream, sites: &mut Vec<Span>) -> bool {
    let start = sites.len();
    // Each attribute follows a top-level comma. A predicate (even a
    // metavariable called `$cfg`) cannot by itself remove the site.
    let mut items = args.iter();
    while let Some(token) = items.next() {
        if matches!(token, TokenTree::Token(t, _) if t.kind == TokenKind::Comma)
            && let Some(TokenTree::Token(name, _)) = items.next()
        {
            if name.kind == TokenKind::Dollar || name.is_ident_named(sym::cfg) {
                sites.push(name.span);
            } else if name.is_ident_named(sym::cfg_attr)
                && let Some(TokenTree::Delimited(_, _, _, inner)) = items.next()
            {
                has_cfg(inner, sites);
            }
        }
    }
    sites.len() > start
}

fn trace(attr: &ast::Attribute) -> Option<&CfgEntry> {
    use ast::SyntheticAttr::{CfgAttrTrace, CfgTrace};
    let ast::AttrKind::Synthetic(t) = &attr.kind else {
        return None;
    };
    let (CfgTrace(cfg) | CfgAttrTrace(cfg)) = &**t;
    Some(cfg)
}

pub(super) fn conditional(attrs: &[ast::Attribute]) -> bool {
    attrs.iter().any(|attr| trace(attr).is_some())
}

pub(super) fn parameter_sources(attrs: &[ast::Attribute], bindings: &mut Vec<Span>) {
    // The outer condition can distinguish repeated parameters even
    // when a field disappears. Ignore attributes emitted by cfg_attr.
    for attr in attrs {
        if let Some(guard) = trace(attr)
            && !attrs
                .iter()
                .any(|a| a.span.contains(attr.span) && !a.span.source_equal(attr.span))
        {
            predicate_sources(guard, &mut |s| bindings.push(s));
        }
    }
}

// Equal predicates can come from different arguments of a repetition.
// Hash only caller offsets within this invocation, never session-local IDs.
pub(super) fn hash_predicate(cfg: &CfgEntry, invocation: Span, hash: &mut impl Hasher) {
    cfg.to_string().hash(hash);
    predicate_sources(cfg, &mut |input| {
        if invocation.contains(input) {
            (input.lo() - invocation.lo()).hash(hash);
        }
    });
}

// A compound predicate can be written in a template with the
// substituted condition inside it. rustc supplies the argument span.
fn predicate_sources(cfg: &CfgEntry, visit: &mut impl FnMut(Span)) {
    if cfg.span().ctxt().is_root() {
        visit(cfg.span());
        return;
    }
    match cfg {
        CfgEntry::All(parts, _) | CfgEntry::Any(parts, _) => {
            for part in parts {
                predicate_sources(part, visit);
            }
        }
        CfgEntry::Not(part, _) => predicate_sources(part, visit),
        _ => {}
    }
}
