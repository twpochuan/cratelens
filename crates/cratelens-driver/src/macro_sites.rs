use rustc_ast::{Attribute, CRATE_NODE_ID, Expr, MacCall};
use rustc_expand::config::StripUnconfigured;
use rustc_interface::interface::Config;
use rustc_lint::{EarlyContext, EarlyLintPass, LintContext, LintPass, LintVec};
use rustc_span::{BytePos, Span, sym};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

type Site = (BytePos, BytePos);

#[derive(Clone, Default)]
pub(crate) struct MacroSites(Arc<Mutex<HashSet<Site>>>);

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
                    disabled: Vec::new(),
                })
            });
        }));
    }

    pub(crate) fn unmatched(&self, expansions: impl Iterator<Item = Span>) -> usize {
        let mut sites = self.0.lock().expect("macro site collection poisoned");
        for site in expansions {
            sites.remove(&(site.lo(), site.hi()));
        }
        sites.len()
    }
}

struct Calls {
    sites: MacroSites,
    disabled: Vec<bool>,
}

impl LintPass for Calls {
    fn name(&self) -> &'static str {
        "Calls"
    }

    fn get_lints(&self) -> LintVec {
        Vec::new()
    }
}

impl EarlyLintPass for Calls {
    fn check_attributes(&mut self, cx: &EarlyContext<'_>, attrs: &[Attribute]) {
        let mut disabled = self.disabled.last().copied().unwrap_or_default();
        if !disabled
            && attrs
                .iter()
                .any(|a| a.has_name(sym::cfg) || a.has_name(sym::cfg_attr))
        {
            // Apply the compiler's own cfg and cfg_attr semantics to the attribute list.
            let mut marker = Expr::dummy();
            marker.attrs = attrs.iter().cloned().collect();
            disabled = StripUnconfigured {
                sess: cx.sess(),
                features: None,
                config_tokens: false,
                lint_node_id: CRATE_NODE_ID,
            }
            .configure(marker)
            .is_none();
        }
        self.disabled.push(disabled);
    }

    fn check_attributes_post(&mut self, _: &EarlyContext<'_>, _: &[Attribute]) {
        self.disabled.pop();
    }

    fn check_mac(&mut self, _: &EarlyContext<'_>, mac: &MacCall) {
        if !self.disabled.last().copied().unwrap_or_default() {
            let span = mac.span();
            self.sites
                .0
                .lock()
                .expect("macro site collection poisoned")
                .insert((span.lo(), span.hi()));
        }
    }
}
