use crate::symbols::{api_kind, definition_path};
use crate::workspace_paths::WorkspacePaths;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, ExprKind, HirId, ItemKind, Node, QPath, UseKind};
use rustc_middle::ty::{self, TyCtxt, TypeckResults};
use rustc_span::hygiene::{ExpnId, ExpnKind};
use rustc_span::{BytePos, Span, Symbol, kw};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

mod api;
mod bindings;
mod visit;

fn source_site(span: Span) -> Option<Span> {
    if span.is_dummy()
        || (!span.ctxt().is_root()
            && matches!(span.ctxt().outer_expn_data().kind, ExpnKind::AstPass(..)))
    {
        return None;
    }
    let site = span.source_callsite();
    (!site.is_dummy()).then_some(site)
}

#[derive(Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Reference {
    file: String,
    line: usize,
    column: usize,
    source: String,
    source_module: String,
    target: String,
    target_module: String,
    unit: String,
    target_unit: String,
    impl_trait: Option<String>,
    origin: String,
    via: Vec<String>,
    binding: Option<String>,
    upstream: Vec<(String, String)>,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<crate::usage::Declaration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    api_owner: Option<String>,
    occurrence: (u64, usize),
    #[serde(skip_serializing_if = "Option::is_none")]
    substitution: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    forwarded: Vec<(u64, u64)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conditional: Vec<(u8, u64)>,
}

pub(crate) struct Collector<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    paths: &'a mut WorkspacePaths,
    macros_seen: HashSet<ExpnId>,
    guarded: HashMap<BytePos, Span>,
    templates: Vec<(usize, HirId, Span)>,
    indexed_modules: HashSet<LocalDefId>,
    prelude_bindings: HashMap<(Symbol, DefId), String>,
    block_imports: HashMap<HirId, Vec<hir::ItemId>>,
    imports: HashMap<(LocalDefId, Symbol, DefId), Vec<LocalDefId>>,
    pub(crate) references: Vec<Reference>,
    pub(crate) unattributed: usize,
}

impl<'a, 'tcx> Collector<'a, 'tcx> {
    pub(crate) fn new(tcx: TyCtxt<'tcx>, paths: &'a mut WorkspacePaths) -> Self {
        let mut prelude_bindings = HashMap::new();
        for item_id in tcx.hir_root_module().item_ids {
            let item = tcx.hir_item(*item_id);
            if !hir::find_attr!(tcx.hir_attrs(item.hir_id()), PreludeImport) {
                continue;
            }
            if let ItemKind::Use(path, UseKind::Glob) = item.kind {
                // rustc keeps the injected glob in HIR but leaves its per-namespace
                // Res entries empty. Follow its actual extern crate and module bindings.
                let mut segments = path
                    .segments
                    .iter()
                    .filter(|s| s.ident.name != kw::PathRoot);
                let prefix = segments
                    .clone()
                    .map(|s| s.ident.name.as_str())
                    .collect::<Vec<_>>()
                    .join("::");
                let Some(first) = segments.next() else {
                    continue;
                };
                let Some(root) = tcx.hir_root_module().item_ids.iter().find_map(|i| {
                    let i = tcx.hir_item(*i);
                    if let ItemKind::ExternCrate(_, name) = i.kind
                        && name.name == first.ident.name
                    {
                        tcx.extern_mod_stmt_cnum(i.owner_id.def_id)
                    } else {
                        None
                    }
                }) else {
                    continue;
                };
                let module = segments.try_fold(root.as_def_id(), |module, segment| {
                    tcx.module_children(module)
                        .iter()
                        .find(|c| {
                            c.ident.name == segment.ident.name
                                && matches!(c.res, Res::Def(DefKind::Mod, _))
                        })
                        .and_then(|c| c.res.opt_def_id())
                });
                let Some(module) = module else { continue };
                let children = match module.as_local() {
                    Some(local) => tcx.module_children_local(local),
                    None => tcx.module_children(module),
                };
                for child in children {
                    if let Some(def) = child.res.opt_def_id() {
                        prelude_bindings.insert(
                            (child.ident.name, def),
                            format!("{prefix}::{}", child.ident.name),
                        );
                    }
                }
            }
        }
        Self {
            prelude_bindings,
            tcx,
            paths,
            references: Vec::new(),
            macros_seen: HashSet::new(),
            guarded: HashMap::new(),
            templates: Vec::new(),
            indexed_modules: HashSet::new(),
            block_imports: HashMap::new(),
            imports: HashMap::new(),
            unattributed: 0,
        }
    }

    pub(crate) fn root_module(&mut self) {
        let span = self.tcx.hir_root_module().spans.inner_span;
        self.marker(hir::CRATE_HIR_ID, span, "module");
    }

    fn types(&self, id: HirId) -> Option<&'tcx TypeckResults<'tcx>> {
        // Anonymous constants have their own type-checking query even when their
        // nodes share the surrounding function's HIR owner.
        let body_owner = self
            .tcx
            .hir_parent_iter(id)
            .take_while(|(parent, _)| parent.owner == id.owner)
            .find_map(|(_, node)| node.associated_body().map(|(owner, _)| owner))
            .unwrap_or(id.owner.def_id);
        self.tcx
            .has_typeck_results(body_owner)
            .then(|| self.tcx.typeck(body_owner))
            .filter(|types| types.hir_owner == id.owner)
    }

    // Signature types are lowered during item collection and need not occur
    // in a body type-checking table. Only use item lowering for signature nodes;
    // body-local inferred types must use their actual TypeckResults.
    fn signature_projection(&self, id: HirId) -> Option<DefId> {
        let Node::Ty(ty) = self.tcx.hir_node(id) else {
            return None;
        };
        if let Some(checked) = self.types(id).and_then(|types| types.node_type_opt(id))
            && let ty::Alias(alias) = checked.kind()
        {
            return Some(alias.kind.def_id());
        }
        // Body type checking may already have normalized Self::Item to its
        // concrete type. The self binding still identifies the implementing trait.
        if let hir::TyKind::Path(QPath::TypeRelative(base, segment)) = ty.kind
            && let hir::TyKind::Path(QPath::Resolved(None, bound)) = base.kind
            && let Res::SelfTyAlias {
                alias_to,
                is_trait_impl: true,
            } = bound.res
            && let Some(item) = self
                .tcx
                .associated_items(self.tcx.impl_trait_id(alias_to))
                .filter_by_name_unhygienic(segment.ident.name)
                .find(|item| item.is_type())
        {
            return Some(item.def_id);
        }
        for (_, parent) in self.tcx.hir_parent_iter(id) {
            match parent {
                Node::Expr(_)
                | Node::Block(_)
                | Node::Pat(_)
                | Node::Param(_)
                | Node::AnonConst(_)
                | Node::ConstBlock(_) => return None,
                Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_) | Node::ForeignItem(_) => {
                    let lowered = rustc_hir_analysis::lower_ty(self.tcx, ty);
                    if let ty::Alias(alias) = *lowered.kind() {
                        return Some(alias.kind.def_id());
                    }
                    return None;
                }
                _ => {}
            }
        }
        None
    }

    fn nominal(&self, id: DefId) -> DefId {
        if matches!(self.tcx.def_kind(id), DefKind::Ctor(..)) {
            self.tcx.parent(id)
        } else {
            id
        }
    }

    fn source_owner(&self, id: HirId) -> DefId {
        if matches!(self.tcx.hir_node(id), Node::Item(item) if matches!(item.kind, ItemKind::Use(..)))
        {
            for (parent, node) in self.tcx.hir_parent_iter(id) {
                match node {
                    Node::Block(_) => return parent.owner.to_def_id(),
                    Node::Item(_) | Node::Crate(_) => break,
                    _ => {}
                }
            }
        }
        id.owner.to_def_id()
    }

    pub(crate) fn finish(
        &mut self,
        sites: &mut crate::macro_sites::Expansions,
        member: impl Fn(DefId) -> bool,
    ) -> Vec<Span> {
        sites.guards(std::mem::take(&mut self.guarded));
        let missing = crate::macro_sites::reconcile(
            self.tcx,
            sites,
            std::mem::take(&mut self.macros_seen),
            member,
            |id, def, span| self.record(id, def, span, "macro", Vec::new()),
        );
        // References are append-only until the sort, including those from reconciliation.
        let ids = self
            .templates
            .iter()
            .filter_map(|&(index, id, _)| (self.references[index].kind != "macro").then_some(id));
        sites.outputs(self.tcx, ids);
        for (index, id, site) in self.templates.drain(..) {
            let r = &mut self.references[index];
            let key = crate::macro_sites::template(
                self.tcx,
                id,
                site,
                r.kind == "macro",
                sites,
                self.paths,
            );
            r.occurrence.0 = key.template;
            r.substitution = key.direct;
            r.forwarded = key.forwarded;
            r.conditional = key.conditional;
        }
        missing
    }

    fn record(
        &mut self,
        id: HirId,
        target: DefId,
        span: Span,
        kind: &'static str,
        mut via: Vec<String>,
    ) {
        let origin = span
            .macro_backtrace()
            .find_map(|exp| exp.macro_def_id)
            .map_or_else(|| "source".to_owned(), |def| definition_path(self.tcx, def));
        // Preserve the identifier for display and waiver matching. An expr
        // fragment may keep that same span even on the HIR callee. In that
        // case record_resolved already verified its parent is the call.
        let site = if matches!(kind, "call" | "method" | "value") && span.ctxt().is_root() {
            let node = self.tcx.hir_span_with_body(id);
            if kind == "call" && node.ctxt().is_root() {
                self.tcx.hir_span_with_body(self.tcx.parent_hir_id(id))
            } else {
                node
            }
        } else {
            span
        };
        let Some(span) = source_site(span) else {
            return;
        };
        let Some((file, line, column)) = self.paths.location(self.tcx.sess.source_map(), span)
        else {
            self.unattributed += 1;
            return;
        };
        let target = self.nominal(target);
        if self.tcx.def_kind(target) == DefKind::TyAlias
            && let Some(adt) = self
                .tcx
                .type_of(target)
                .instantiate_identity()
                .skip_norm_wip()
                .ty_adt_def()
        {
            via.push(definition_path(self.tcx, adt.did()));
        }
        if let Some(implementation) = self.tcx.impl_of_assoc(target)
            && let Some(adt) = self
                .tcx
                .type_of(implementation)
                .instantiate_identity()
                .skip_norm_wip()
                .ty_adt_def()
        {
            via.push(format!(
                "{}::{}",
                definition_path(self.tcx, adt.did()),
                self.tcx.item_name(target)
            ));
        }
        let target_module = self.module_of(target);
        let target_unit = format!("{:?}", self.tcx.stable_crate_id(target.krate));
        let usage = if kind == "definition" || kind == "module" {
            crate::usage::declaration(self.tcx, target)
        } else {
            None
        };
        let target = definition_path(self.tcx, target);
        via.retain(|path| path != &target);
        via.sort();
        via.dedup();
        if !site.ctxt().is_root() {
            self.templates.push((self.references.len(), id, site));
        }
        self.references.push(Reference {
            occurrence: (0, 0),
            substitution: None,
            forwarded: Vec::new(),
            conditional: Vec::new(),
            source: definition_path(self.tcx, self.source_owner(id)),
            source_module: definition_path(self.tcx, self.tcx.parent_module(id).to_def_id()),
            target,
            target_module,
            target_unit,
            unit: format!(
                "{:?}",
                self.tcx.stable_crate_id(rustc_hir::def_id::LOCAL_CRATE)
            ),
            impl_trait: if kind == "construct" {
                self.construct_trait(id)
            } else {
                None
            },
            usage,
            api_owner: None,
            origin,
            binding: None,
            upstream: Vec::new(),
            via,
            kind,
            file,
            line,
            column,
        });
    }

    fn module_of(&self, mut definition: DefId) -> String {
        while self.tcx.def_kind(definition) != DefKind::Mod {
            let Some(parent) = self.tcx.opt_parent(definition) else {
                break;
            };
            definition = parent;
        }
        definition_path(self.tcx, definition)
    }

    fn construct_trait(&self, id: HirId) -> Option<String> {
        let mut definition = id.owner.to_def_id();
        while self.tcx.def_kind(definition) != DefKind::Mod {
            if let Some(implementation) = self.tcx.impl_of_assoc(definition)
                && self.tcx.impl_is_of_trait(implementation)
            {
                api_kind(self.tcx, definition.as_local()?)?;
                return Some(definition_path(
                    self.tcx,
                    self.tcx.impl_trait_id(implementation),
                ));
            }
            definition = self.tcx.opt_parent(definition)?;
        }
        None
    }

    fn marker(&mut self, id: HirId, span: Span, kind: &'static str) {
        let before = self.references.len();
        self.record(id, id.owner.to_def_id(), span, kind, Vec::new());
        if self.references.len() != before && matches!(kind, "unsafe" | "ffi") {
            self.references.last_mut().unwrap().target = format!("@{kind}");
        }
    }

    fn record_resolved(
        &mut self,
        id: HirId,
        mut target: DefId,
        span: Span,
        mut kind: &'static str,
        mut via: Vec<String>,
    ) {
        if let Node::Expr(expr) = self.tcx.hir_node(id)
            && let Node::Expr(parent) = self.tcx.parent_hir_node(id)
            && let ExprKind::Call(callee, _) = parent.kind
            && callee.hir_id == id
            && let Some(types) = self.types(id)
            && let ty::FnDef(declared, args) = *types.expr_ty(expr).kind()
        {
            kind = "call";
            via.push(definition_path(self.tcx, self.nominal(target)));
            via.push(definition_path(self.tcx, self.nominal(declared)));
            target = self.dispatch(id, declared, args);
        }
        self.record(id, target, span, kind, via);
    }

    fn dispatch(&self, id: HirId, declared: DefId, args: ty::GenericArgsRef<'tcx>) -> DefId {
        if self.tcx.trait_of_assoc(declared).is_some()
            && let Ok(Some(instance)) = ty::Instance::try_resolve(
                self.tcx,
                ty::TypingEnv::post_analysis(self.tcx, id.owner.def_id),
                declared,
                args,
            )
            && let ty::InstanceKind::Item(target) = instance.def
        {
            return target;
        }
        declared
    }
}
