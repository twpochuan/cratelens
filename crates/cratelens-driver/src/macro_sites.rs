use rustc_hir::{self as hir, HirId, def_id::DefId};
use rustc_middle::ty::TyCtxt;
use rustc_span::hygiene::{ExpnData, MacroKind};
use rustc_span::{DUMMY_SP, ExpnId, ExpnKind, LocalExpnId, Span, Symbol};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

// The pinned compiler assigns dense, append-only local expansion IDs but has no
// public iterator. Reserve a fully initialized end marker after analysis. Never
// expose these session-local IDs in facts or compare their order across units.
fn local_expansions(tcx: TyCtxt<'_>) -> impl Iterator<Item = ExpnId> {
    let end = tcx.with_stable_hashing_context(|hcx| {
        let marker = ExpnData::default(
            ExpnKind::Macro(MacroKind::Bang, Symbol::intern("cratelens_end")),
            DUMMY_SP,
            tcx.sess.edition(),
            None,
            None,
        );
        LocalExpnId::fresh(marker, hcx)
    });
    (1..end.as_u32())
        .map(|i| LocalExpnId::from_u32(i).to_expn_id())
        .filter(|id| !id.expn_hash().is_root())
}

// rustc resolves only active invocations. Keep source calls even when forwarded
// through other macros, and attribute output even when it rebuilt the tokens.
// The HIR walk handles references generated inside bang macros and derives.
pub(crate) fn reconcile(
    tcx: TyCtxt<'_>,
    seen: HashSet<ExpnId>,
    mut record: impl FnMut(HirId, DefId, Span),
) -> Vec<Span> {
    let mut calls = Vec::new();
    for id in local_expansions(tcx) {
        let expansion = id.expn_data();
        let span = expansion.call_site;
        if matches!(expansion.kind, ExpnKind::Macro(MacroKind::Bang, _))
            && (span.ctxt().is_root()
                || matches!(
                    span.ctxt().outer_expn_data().kind,
                    ExpnKind::Macro(MacroKind::Attr, _)
                ))
        {
            calls.push((span, expansion.macro_def_id, seen.contains(&id)));
        }
    }

    // Eager arguments like env! in concat!(env!(...)) can disappear before
    // HIR. Recover only source arguments of an attributed macro. Use the
    // innermost body because an argument may declare another function.
    calls.sort_unstable_by_key(|(span, ..)| span.lo());
    let mut outer = DUMMY_SP;
    let mut missing = Vec::new();
    for (span, target, attributed) in calls {
        if attributed {
            if span.ctxt().is_root() && span.hi() > outer.hi() {
                outer = span;
            }
        } else if let Some(def) = target
            && span.ctxt().is_root()
            && outer.lo() < span.lo()
            && span.hi() < outer.hi()
            && let Some(owner) = enclosing_body(tcx, span)
        {
            record(owner, def, span);
        } else {
            missing.push(span.source_callsite());
        }
    }
    missing
}

fn enclosing_body(tcx: TyCtxt<'_>, span: Span) -> Option<HirId> {
    tcx.hir_body_owners()
        .map(|id| tcx.local_def_id_to_hir_id(id))
        .map(|id| (tcx.hir_span_with_body(id), id))
        .filter(|(body, _)| body.ctxt().is_root() && body.contains(span))
        .min_by_key(|(body, _)| body.hi() - body.lo())
        .map(|(_, id)| id)
}

// Distinct cfg branches can share an outer call site. Identify the template
// spans on the way out, using file offsets rather than session-global IDs.
pub(crate) fn template(
    tcx: TyCtxt<'_>,
    id: HirId,
    mut span: Span,
    conditional_sites: &mut BTreeMap<u64, BTreeSet<u64>>,
) -> u64 {
    if span.ctxt().is_root() {
        return 0;
    }
    let mut hash = DefaultHasher::new();
    let map = tcx.sess.source_map();
    while !span.ctxt().is_root() {
        if !span.is_dummy() {
            let loc = map.lookup_byte_offset(span.lo());
            (&loc.sf.name, loc.pos, span.hi() - span.lo()).hash(&mut hash);
        }
        span = span.ctxt().outer_expn_data().call_site;
    }
    let mut optional = None;
    // Repetitions can substitute different cfg predicates at the same span.
    // Hash rustc's spelling, not its session-local spans and symbol IDs.
    // Optional cfg_attr output can vary even when the same call survives.
    for node in std::iter::once(id).chain(tcx.hir_parent_id_iter(id)) {
        let attrs = tcx.hir_attrs(node);
        if let Some(trace) = hir::find_attr!(attrs, CfgTrace(t) => t) {
            for (cfg, attr) in trace {
                // A direct cfg spans the entire #[...] attribute. A cfg
                // emitted by cfg_attr spans just its inner meta item.
                if hir::find_attr!(attrs, CfgAttrTrace)
                    && map
                        .span_to_snippet(*attr)
                        .is_ok_and(|text| !text.starts_with('#'))
                {
                    // An optional predicate may be absent in another unit.
                    // Preserve positive evidence separately so conflicting
                    // substitutions cannot be silently treated as one.
                    if attr.from_expansion() {
                        let witness = optional.get_or_insert_with(DefaultHasher::new);
                        let loc = map.lookup_byte_offset(attr.lo());
                        (loc.pos, cfg.to_string()).hash(witness);
                        if span.contains(cfg.span()) {
                            (cfg.span().lo() - span.lo()).hash(witness);
                        }
                    }
                    continue;
                }
                cfg.to_string().hash(&mut hash);
            }
        }
    }
    let template = hash.finish();
    if let Some(optional) = optional {
        let loc = map.lookup_byte_offset(span.lo());
        (&loc.sf.name, loc.pos).hash(&mut hash);
        conditional_sites
            .entry(hash.finish())
            .or_default()
            .insert(optional.finish());
    }
    template
}
