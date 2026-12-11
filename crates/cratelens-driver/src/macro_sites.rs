extern crate rustc_attr_parsing;
extern crate rustc_parse;

use rustc_ast::token;
use rustc_ast::tokenstream::{TokenStream, TokenTree};
use rustc_ast::{AttrArgs, AttrItemKind, AttrKind, Attribute, Crate, Item, ItemKind, MacCall};
use rustc_expand::config::pre_configure_attrs;
use rustc_hir::def::{DefKind, MacroKinds};
use rustc_hir::{self as hir, Node, UseKind};
use rustc_interface::interface::Config;
use rustc_lint::{EarlyContext, EarlyLintPass, LintContext, LintPass, LintVec};
use rustc_middle::ty::TyCtxt;
use rustc_parse::exp;
use rustc_span::{BytePos, Span, Symbol, sym};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type Site = (BytePos, BytePos);

fn site(span: Span) -> Site {
    (span.lo(), span.hi())
}

#[derive(Clone, Default)]
pub(crate) struct MacroSites(Arc<Mutex<HashMap<Site, Option<TestAttribute>>>>);

impl MacroSites {
    pub(crate) fn observe(&self, config: &mut Config) {
        let sites = self.clone();
        let existing = config.register_lints.take();
        config.register_lints = Some(Box::new(move |sess, store| {
            if let Some(register) = &existing {
                register(sess, store);
            }
            let sites = sites.clone();
            store.register_pre_expansion_pass(move || {
                Box::new(Calls {
                    sites: sites.clone(),
                    scopes: Vec::new(),
                })
            });
        }));
    }

    pub(crate) fn unmatched(
        &self,
        tcx: TyCtxt<'_>,
        expansions: impl Iterator<Item = Span>,
    ) -> usize {
        let mut sites = self.0.lock().expect("macro site collection poisoned");
        for span in expansions {
            sites.remove(&site(span));
        }
        if sites.values().all(Option::is_none) {
            return sites.len();
        }
        let shadows = test_attribute_imports(tcx);
        let mut modules = Vec::new();
        tcx.hir_for_each_module(|id| modules.push(tcx.hir_get_module(id).0.spans.inner_span));
        sites
            .values()
            .filter(|attr| {
                attr.is_none_or(|attr| {
                    shadows.iter().any(|&(shadow, scope)| {
                        attr.name == shadow
                            && scope.is_none_or(|s| {
                                s.contains(attr.span)
                                    && !modules.iter().any(|m| {
                                        s.contains(*m)
                                            && !s.source_equal(*m)
                                            && m.contains(attr.span)
                                    })
                            })
                    })
                })
            })
            .count()
    }
}

// A bare test or bench attribute may resolve to an imported proc macro. Use
// resolved imports even if the macro renamed its input or emitted no HIR.
fn test_attribute_imports(tcx: TyCtxt<'_>) -> Vec<(Symbol, Option<Span>)> {
    let mut imports = Vec::new();
    for item in tcx.hir_free_items().map(|id| tcx.hir_item(id)) {
        let scope = tcx
            .hir_parent_iter(item.hir_id())
            .find_map(|(_, node)| match node {
                Node::Block(b) => Some(b.span),
                Node::Item(i) if let hir::ItemKind::Mod(_, m) = i.kind => Some(m.spans.inner_span),
                Node::Crate(m) => Some(m.spans.inner_span),
                _ => None,
            });
        let mut consider = |name, def, scope| {
            if matches!(name, sym::test | sym::bench)
                && let Some(def) = def
                && let DefKind::Macro(kinds) = tcx.def_kind(def)
                && kinds.contains(MacroKinds::ATTR)
                && !hir::find_attr!(tcx, def, RustcBuiltinMacro { builtin_name, .. }
                    if matches!(builtin_name.unwrap_or_else(|| tcx.item_name(def)), sym::test | sym::bench))
            {
                imports.push((name, scope));
            }
        };
        let glob = match item.kind {
            hir::ItemKind::Use(path, UseKind::Single(alias)) => {
                for res in path.res.present_items() {
                    consider(alias.name, res.opt_def_id(), scope);
                }
                None
            }
            hir::ItemKind::Use(path, UseKind::Glob) => path
                .res
                .present_items()
                .find_map(|res| res.opt_def_id())
                .map(|def| (def, scope, None)),
            hir::ItemKind::ExternCrate(..)
                if let Some(arguments) = hir::find_attr!(tcx, item.hir_id(), MacroUse { arguments, .. } => arguments) =>
            {
                let selected = match arguments {
                    hir::attrs::MacroUseArgs::UseAll => None,
                    hir::attrs::MacroUseArgs::UseSpecific(names) => Some(names.as_slice()),
                };
                tcx.extern_mod_stmt_cnum(item.owner_id.def_id)
                    .map(|krate| (krate.as_def_id(), None, selected))
            }
            _ => None,
        };
        if let Some((module, scope, selected)) = glob {
            let children = match module.as_local() {
                Some(local) => tcx.module_children_local(local),
                None => tcx.module_children(module),
            };
            for child in children {
                if selected
                    .is_none_or(|names| names.iter().any(|name| name.name == child.ident.name))
                {
                    consider(child.ident.name, child.res.opt_def_id(), scope);
                }
            }
        }
    }
    imports
}

#[derive(Clone, Copy)]
struct TestAttribute {
    name: Symbol,
    span: Span,
}

#[derive(Clone, Copy, Default)]
struct Scope {
    disabled: bool,
    test_attribute: Option<TestAttribute>,
    test_function: Option<TestAttribute>,
}

struct Calls {
    sites: MacroSites,
    scopes: Vec<Scope>,
}

impl LintPass for Calls {
    fn name(&self) -> &'static str {
        "Calls"
    }

    fn get_lints(&self) -> LintVec {
        Vec::new()
    }
}

// Only the first non-inert attribute can establish that rustc strips the function.
// Keep its own lexical position even when the body enters another module.
fn inspect_attributes(
    cx: &EarlyContext<'_>,
    attrs: &[Attribute],
    first_active: &mut Option<TestAttribute>,
    seen_active: &mut bool,
) -> bool {
    attrs.iter().all(|attr| {
        if attr.has_name(sym::cfg) {
            return !pre_configure_attrs(cx.sess(), std::slice::from_ref(attr)).is_empty();
        }
        if attr.has_name(sym::cfg_attr) {
            return inspect_attributes(cx, &cfg_attr_items(cx, attr), first_active, seen_active);
        }
        if !cx.sess().opts.test && !*seen_active && !rustc_attr_parsing::is_builtin_attr(attr) {
            *seen_active = true;
            if let Some(name @ (sym::test | sym::bench)) = attr.name() {
                *first_active = Some(TestAttribute {
                    name,
                    span: attr.span,
                });
            }
        }
        true
    })
}

// Evaluate the predicate through rustc's diagnostic-free cfg path. Rustc will
// lint it once in the real item scope. Parse only the enabled attribute list.
fn cfg_attr_items(cx: &EarlyContext<'_>, attr: &Attribute) -> Vec<Attribute> {
    let mut predicate = attr.clone();
    let AttrKind::Normal(normal) = &mut predicate.kind else {
        return Vec::new();
    };
    let AttrItemKind::Unparsed(AttrArgs::Delimited(args)) = &mut normal.item.args else {
        return Vec::new();
    };
    let mut parts = args.tokens.iter();
    let condition = parts
        .by_ref()
        .take_while(|tree| !matches!(tree, TokenTree::Token(t, _) if t.kind == token::Comma))
        .cloned()
        .collect();
    let items = TokenStream::new(parts.cloned().collect());
    normal.item.path.segments[0].ident.name = sym::cfg;
    args.tokens = TokenStream::new(condition);
    let sess = cx.sess();
    if pre_configure_attrs(sess, &[predicate]).is_empty() {
        return Vec::new();
    }
    rustc_parse::parse_in(&sess.psess, items, "cfg_attr items", |parser| {
        let mut attrs = Vec::new();
        while parser.token != token::Eof {
            let start = parser.token.span;
            let item = parser.parse_attr_item(rustc_parse::parser::ForceCollect::No)?;
            attrs.push(rustc_ast::attr::mk_attr_from_item(
                &sess.psess.attr_id_generator,
                item,
                None,
                attr.style,
                start.to(parser.prev_token.span),
            ));
            if parser.token != token::Eof {
                parser.expect(exp!(Comma))?;
            }
        }
        Ok(attrs)
    })
    .unwrap_or_else(|error| {
        error.cancel();
        Vec::new()
    })
}

impl EarlyLintPass for Calls {
    fn check_attributes(&mut self, cx: &EarlyContext<'_>, attrs: &[Attribute]) {
        let mut scope = self.scopes.last().copied().unwrap_or_default();
        if !scope.disabled {
            scope.test_attribute = None;
            scope.disabled = !inspect_attributes(cx, attrs, &mut scope.test_attribute, &mut false);
        }
        self.scopes.push(scope);
    }

    fn check_attributes_post(&mut self, _: &EarlyContext<'_>, _: &[Attribute]) {
        self.scopes.pop();
    }

    fn check_crate(&mut self, cx: &EarlyContext<'_>, krate: &Crate) {
        // rustc supplies pre-configured root attributes to check_attributes;
        // those omit the false cfg that strips this crate.
        self.check_attributes(cx, &krate.attrs);
    }

    fn check_crate_post(&mut self, _: &EarlyContext<'_>, _: &Crate) {
        self.scopes.pop();
    }

    fn check_item(&mut self, _: &EarlyContext<'_>, item: &Item) {
        if let Some(scope) = self.scopes.last_mut()
            && scope.test_attribute.is_some()
            && matches!(item.kind, ItemKind::Fn(_))
        {
            scope.test_function = scope.test_attribute;
        }
    }

    fn check_mac(&mut self, _: &EarlyContext<'_>, mac: &MacCall) {
        let scope = self.scopes.last().copied().unwrap_or_default();
        if !scope.disabled {
            self.sites
                .0
                .lock()
                .expect("macro site collection poisoned")
                .insert(site(mac.span()), scope.test_function);
        }
    }
}
