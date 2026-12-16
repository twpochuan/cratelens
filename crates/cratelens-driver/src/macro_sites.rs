mod conditions;
mod occurrences;
mod siblings;
mod substitutions;
mod templates;

use crate::workspace_paths::WorkspacePaths;
pub(crate) use occurrences::Expansions;
use rustc_ast::attr::data_structures::CfgEntry;
use rustc_hir::{self as hir, HirId, def_id::DefId};
use rustc_middle::ty::TyCtxt;
use rustc_span::hygiene::{ExpnData, MacroKind};
use rustc_span::{DUMMY_SP, ExpnId, ExpnKind, LocalExpnId, Span, Symbol};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use substitutions::{call_chain, emitted_by, receiver, receives};
use templates::fingerprint;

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

// Reconcile active source and attribute calls, including invocations written
// in workspace templates. Do not import dependencies of external templates.
pub(crate) fn reconcile(
    tcx: TyCtxt<'_>,
    sites: &mut Expansions,
    seen: impl Fn(ExpnId) -> bool,
    member: impl Fn(DefId) -> bool,
    mut record: impl FnMut(HirId, DefId, Span),
) -> Vec<Span> {
    let mut attributed = HashMap::<_, Vec<Span>>::new();
    let mut pending = Vec::new();
    for id in local_expansions(tcx) {
        let expansion = id.expn_data();
        let span = expansion.call_site;
        if !matches!(expansion.kind, ExpnKind::Macro(MacroKind::Bang, _)) {
            continue;
        }
        sites.invocation(span);
        if seen(id) {
            attributed.entry(span.ctxt()).or_default().push(span);
            continue;
        }
        if !span.ctxt().is_root() {
            let parent = span.ctxt().outer_expn_data();
            let tracked = match parent.kind {
                ExpnKind::Macro(MacroKind::Attr, _) => true,
                ExpnKind::Macro(MacroKind::Bang | MacroKind::Derive, _) => {
                    parent.macro_def_id.is_some_and(&member)
                }
                _ => false,
            };
            if !tracked {
                continue;
            }
        }
        pending.push((span, expansion.macro_def_id));
    }

    // Eager arguments can vanish before HIR. Look for a strictly enclosing
    // attributed invocation in the same expansion, never a sibling expansion
    // of the same template or just the wrapper's own call site.
    let mut missing = Vec::new();
    for (span, target) in pending {
        if let Some(def) = target
            && call_chain(span).any(|site| {
                attributed.get(&site.ctxt()).is_some_and(|calls| {
                    calls
                        .iter()
                        .any(|outer| outer.lo() < site.lo() && site.hi() < outer.hi())
                })
            })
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
    // A template can itself declare the innermost function.
    call_chain(span).find_map(|site| {
        tcx.hir_body_owners()
            .map(|id| tcx.local_def_id_to_hir_id(id))
            .map(|id| (tcx.hir_span_with_body(id), id))
            .filter(|(body, _)| body.ctxt() == site.ctxt() && body.contains(site))
            .min_by_key(|(body, _)| body.hi() - body.lo())
            .map(|(_, id)| id)
    })
}

// Rust lowers T::Item as a type-relative path. Preserve its existing
// evidence kind while locating it like <T as Trait>::Item.
fn type_reference(tcx: TyCtxt<'_>, id: HirId, kind: &str) -> bool {
    matches!(kind, "type" | "trait")
        || (kind == "value" && matches!(tcx.hir_node(id), hir::Node::Ty(_)))
}

// Keep the identifier span for display and waiver keys. A name supplied
// by the caller can belong to several distinct references in the template.
pub(crate) fn occurrence_site(
    tcx: TyCtxt<'_>,
    id: HirId,
    kind: &str,
    span: Span,
    parameters: &HashMap<HirId, Option<Span>>,
) -> Span {
    let exposure = matches!(kind, "api" | "api_hidden" | "usage_signature");
    if exposure {
        if let Some(Some(input)) = parameters.get(&id) {
            return *input;
        }
        // A type macro can have different definitions at one public
        // position. Find its call within the surrounding declaration.
        let owner = tcx.hir_span_with_body(id.owner.into());
        if let Some(slot) = span.find_ancestor_inside_same_ctxt(owner) {
            return slot;
        }
    }
    if exposure || type_reference(tcx, id, kind) {
        // An interpolated type can retain the caller's hygiene. Find
        // the nearest parameter, bound or item that supplied the type.
        for node in std::iter::once(id)
            .chain(tcx.hir_parent_id_iter(id))
            .take_while(|p| p.owner == id.owner)
        {
            let site = parameters
                .get(&node)
                .copied()
                .flatten()
                .filter(|p| p.from_expansion())
                .unwrap_or_else(|| tcx.hir_span_with_body(node));
            // Type macros can provide the argument through another call.
            // A shared caller alone does not identify the receiving slot.
            if receives(site, span) {
                return site;
            }
        }
        if exposure {
            return span;
        }
    }
    if !span.ctxt().is_root() {
        return span;
    }
    match kind {
        // These two call-site facts are recorded on the call itself.
        "construct" | "ffi"
            if let hir::Node::Expr(expr) = tcx.hir_node(id)
                && matches!(expr.kind, hir::ExprKind::Call(..)) =>
        {
            expr.span
        }
        "definition" | "call" | "method" | "value" | "field" | "type" | "trait" | "import"
        | "reexport" => {
            let node = tcx.hir_span_with_body(id);
            if kind == "call" && node.ctxt().is_root() {
                // An expr fragment can preserve the name even on the callee.
                // record_resolved already verified its parent is the call.
                tcx.hir_span_with_body(tcx.parent_hir_id(id))
            } else {
                node
            }
        }
        _ => span,
    }
}

// Distinct cfg branches can share an outer call site. Identify the template
// spans on the way out, using file offsets rather than session-global IDs.
#[derive(Default)]
pub(crate) struct Identity {
    pub template: u64,
    pub direct: Option<u64>,
    pub forwarded: Vec<(u64, u64)>,
    pub conditional: Vec<((u8, u64), u64)>,
}

pub(crate) fn template(
    tcx: TyCtxt<'_>,
    id: HirId,
    (site, original): (Span, Span),
    kind: &str,
    module: &str,
    sites: &mut Expansions,
    paths: &mut WorkspacePaths,
) -> Identity {
    // Only a receiving guard gives caller input a new template.
    // Sibling positions can only disprove a match.
    let mut template = site.from_expansion().then_some(site);
    let hash_chain = |paths: &mut WorkspacePaths, mut span: Span, hash: &mut DefaultHasher| {
        while span.from_expansion() {
            hash_site(tcx, paths, span, hash);
            span = span.ctxt().outer_expn_data().call_site;
        }
        span
    };
    let mut positions = None;
    let mut branches = Vec::new();
    let mut ordinary = BTreeMap::<_, DefaultHasher>::new();
    let (mut path, mut inputs) = (DefaultHasher::new(), DefaultHasher::new());
    let mut child = id;
    // A guard on a generated module or impl can also receive a call.
    // A caller-supplied owner keeps its own body through all such guards.
    let owner = tcx.hir_span_with_body(id.owner.into());
    let forwarded =
        |node: HirId, attr| (node.is_owner() || node.owner != id.owner) && receives(attr, owner);
    for node in std::iter::once(id).chain(tcx.hir_parent_id_iter(id)) {
        if node.owner == id.owner {
            if let Some((span, index)) =
                siblings::position(tcx, node, site, &mut sites.templates, &mut sites.siblings)
            {
                let witness = positions.get_or_insert_with(DefaultHasher::new);
                hash_chain(paths, span, witness);
                index.hash(witness);
            }
            if node != id
                && let hir::Node::Expr(e) = tcx.hir_node(node)
                && let hir::ExprKind::If(cond, ..) = e.kind
                && e.span.from_expansion()
                && child != cond.hir_id
                && let Some(&(input, selected)) = sites.conditions.get(&cond.hir_id)
            {
                if selected {
                    branches.push(input);
                } else {
                    // Changing a wrapper definition can change its own
                    // condition without hiding a comparable outer one.
                    let mut site = DefaultHasher::new();
                    hash_chain(paths, e.span, &mut site);
                    let site = site.finish();
                    site.hash(&mut path);
                    input.hash(&mut inputs);
                    input.hash(ordinary.entry(site).or_default());
                }
            }
            child = node;
        }
        if node.is_owner() && (template.is_some() || !owner.from_expansion()) {
            break;
        }
        if template.is_none() {
            template = receiver(tcx, &mut sites.templates, tcx.hir_attrs(node), site)
                .filter(|&guard| !forwarded(node, guard));
        }
    }
    let mut conditional = Vec::new();
    if !branches.is_empty() {
        conditional.push(((8, 0), fingerprint(&branches)));
    }
    // Separate condition totals can hide a swap of their inputs.
    if ordinary.len() > 1 {
        conditional.push(((10, path.finish()), inputs.finish()));
    }
    for (site, values) in ordinary {
        conditional.push(((9, site), values.finish()));
    }
    if let Some(positions) = positions {
        conditional.push(((7, 0), positions.finish()));
    }
    let Some(template_span) = template else {
        return Identity {
            conditional,
            ..Identity::default()
        };
    };
    let output = if kind == "macro" {
        call_chain(tcx.hir_span_with_body(id))
            .find(|s| s.from_expansion() && s.ctxt().outer_expn_data().call_site == template_span)
            .map(|s| s.ctxt().outer_expn())
    } else {
        None
    };
    let mut hash = DefaultHasher::new();
    // The same source file can be compiled under several module paths.
    module.hash(&mut hash);
    let map = tcx.sess.source_map();
    // Direct references inside a function pointer retain their own
    // parameter sites. The public signature still counts the outer slot.
    if type_reference(tcx, id, kind) {
        sites.type_positions(tcx, id, |span| hash_site(tcx, paths, span, &mut hash));
        // Different type macros can feed the same public parameter.
        // A direct reference retains the producer as well as the slot.
        if original != template_span {
            hash_chain(paths, original, &mut hash);
        }
    }
    let span = hash_chain(paths, template_span, &mut hash);
    let mut guards = BTreeSet::new();
    let mut nested_guards = BTreeSet::new();
    let mut emitted = BTreeSet::new();
    // Equal predicates can come from different arguments of a repetition.
    // Compare their sources without treating each observation as another call.
    let predicate = |paths: &mut WorkspacePaths, cfg: &CfgEntry, attr: Span| {
        let mut witness = DefaultHasher::new();
        hash_site(tcx, paths, attr, &mut witness);
        cfg.to_string().hash(&mut witness);
        conditions::predicate_sources(cfg, &mut |input| {
            if span.contains(input) {
                (input.lo() - span.lo()).hash(&mut witness);
            }
        });
        witness.finish()
    };
    for node in std::iter::once(id).chain(tcx.hir_parent_id_iter(id)) {
        let attrs = tcx.hir_attrs(node);
        if attrs.is_empty() {
            continue;
        }
        let skip =
            |attr: Span| output.is_some_and(|expn| emitted_by(attr, expn)) || forwarded(node, attr);
        // A caller may supply a macro invocation instead of a plain
        // expression. Keep the inner expansion and its receiving site.
        if let Some(guard) = receiver(tcx, &mut sites.templates, attrs, template_span)
            && !skip(guard)
        {
            // The same inner guard can receive its input from distinct calls.
            hash_chain(paths, guard, &mut hash);
        }
        if let Some(trace) = hir::find_attr!(attrs, CfgAttrTrace(t) => t) {
            for (cfg, attr) in trace {
                if !skip(*attr) && sites.templates.repeated_guard(tcx, *attr) {
                    // An optional inner trace may be absent in one unit.
                    // Keep it separate from the enclosing predicate.
                    let nested = trace
                        .iter()
                        .any(|(_, outer)| outer.contains(*attr) && !outer.source_equal(*attr));
                    let group = if nested {
                        &mut nested_guards
                    } else {
                        &mut guards
                    };
                    group.insert(predicate(paths, cfg, *attr));
                }
            }
        }
        if let Some(trace) = hir::find_attr!(attrs, CfgTrace(t) => t) {
            for (cfg, attr) in trace {
                if skip(*attr) {
                    continue;
                }
                // A direct cfg spans the entire #[...] attribute. A cfg
                // emitted by cfg_attr spans just its inner meta item.
                let optional = crate::compiler::cfg_attr(attrs)
                    && map
                        .span_to_snippet(*attr)
                        .is_ok_and(|text| !text.starts_with('#'));
                if optional {
                    if attr.from_expansion() {
                        emitted.insert(predicate(paths, cfg, *attr));
                    }
                    continue;
                }
                if sites.templates.repeated_guard(tcx, *attr) {
                    guards.insert(predicate(paths, cfg, *attr));
                }
                cfg.to_string().hash(&mut hash);
            }
        }
    }
    let loc = map.lookup_byte_offset(span.lo());
    hash_file(tcx, paths, span, &loc.sf, &mut hash);
    loc.pos.hash(&mut hash);
    let template = hash.finish();
    let projection = sites.identify(tcx, id, template_span, output, &mut hash);
    let instance = hash.finish();
    // A condition can survive even when cfg_attr did not emit a cfg.
    // Conflicting predicates disprove a match without granting a new site.
    for (kind, values) in [(4, &guards), (5, &nested_guards), (0, &emitted)] {
        if !values.is_empty() {
            conditional.push(((kind, 0), fingerprint(values)));
        }
    }
    let emitter = projection.map_or(output, |(inputs, enclosing)| {
        conditional.push(((1, 0), inputs));
        enclosing
    });
    let direct = (instance != template).then_some(instance);
    if let Some(expn) = emitter
        && let Some(inputs) = sites.conditional.get(&expn)
    {
        conditional.push(((2, 0), fingerprint(inputs)));
    }
    let forwarded = emitter
        .filter(|_| direct.is_some())
        .map(|id| sites.forwarded(id))
        .unwrap_or_default();
    Identity {
        template,
        direct,
        forwarded,
        conditional,
    }
}

fn hash_site(tcx: TyCtxt<'_>, paths: &mut WorkspacePaths, span: Span, hash: &mut DefaultHasher) {
    if !span.is_dummy() {
        let loc = tcx.sess.source_map().lookup_byte_offset(span.lo());
        hash_file(tcx, paths, span, &loc.sf, hash);
        (loc.pos, span.hi() - span.lo()).hash(hash);
    }
}

// A template is a tie-breaker between sites at the same visible position.
// Checking out the same sources elsewhere must not change waiver allocation.
fn hash_file(
    tcx: TyCtxt<'_>,
    paths: &mut WorkspacePaths,
    span: Span,
    file: &rustc_span::SourceFile,
    hash: &mut DefaultHasher,
) {
    // An imported relative path belongs to the producer's working directory.
    if file.cnum == rustc_hir::def_id::LOCAL_CRATE
        && let Some(relative) = paths.workspace_file(&file.name)
    {
        (
            "workspace",
            relative.replace(std::path::MAIN_SEPARATOR, "/"),
        )
            .hash(hash);
    } else if span.from_expansion()
        && let Some(def) = span.ctxt().outer_expn_data().macro_def_id
    {
        ("macro", crate::symbols::definition_path(tcx, def)).hash(hash);
    } else {
        ("other", file.src_hash).hash(hash);
    }
}
