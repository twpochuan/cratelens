use crate::identity::{Identity, Names};
use crate::symbols::{api_kind, definition_path};
use crate::workspace_paths::WorkspacePaths;
use rustc_hir::def::{DefKind, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind, Node, QPath};
use rustc_middle::ty::{self, TyCtxt, TypeckResults};
use rustc_span::hygiene::{ExpnId, ExpnKind};
use rustc_span::{BytePos, Span, Symbol};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

mod api;
mod bindings;
mod bounds;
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
pub(crate) struct Export {
    pub key: String,
    pub paths: Vec<String>,
    pub upstream: Vec<(String, String)>,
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
    origin_unit: Option<String>,
    #[serde(skip_serializing_if = "Identity::plain")]
    source_key: Identity,
    #[serde(skip_serializing_if = "Identity::plain")]
    target_key: Identity,
    #[serde(skip_serializing_if = "Identity::plain")]
    origin_key: Identity,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    restricted_trait: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    uncertain_parameter: bool,
    via: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    former_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    os_export: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    import_leaf: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    route: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    possible_route: Vec<u32>,
    upstream: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exports: Vec<Export>,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<crate::usage::Declaration>,
    // Only the compiler graph uses these indices. They can change on any edit.
    categories: (&'static str, &'static str),
    source_index: u32,
    target_index: u32,
    module_index: u32,
    occurrence: (u64, usize),
    #[serde(skip_serializing_if = "Option::is_none")]
    substitution: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    forwarded: Vec<(u64, u64)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conditional: Vec<(u8, u64)>,
}

impl Reference {
    // Only the selected use leaves can keep their producers reachable.
    fn import_route(&mut self, tcx: TyCtxt<'_>, route: impl Iterator<Item = LocalDefId>) {
        self.route = route
            .filter(|&def| tcx.def_kind(def) == DefKind::Use)
            .map(|def| {
                tcx.local_def_id_to_hir_id(def)
                    .owner
                    .def_id
                    .local_def_index
                    .as_u32()
            })
            .collect();
        self.route.sort_unstable();
        self.route.dedup();
    }
}

pub(crate) struct Collector<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    names: Names<'tcx>,
    paths: &'a mut WorkspacePaths,
    macros_seen: HashMap<ExpnId, (Vec<u32>, Vec<u32>)>,
    declarations: Vec<(usize, DefId)>,
    guarded: HashMap<BytePos, Span>,
    templates: Vec<(usize, HirId, Span, Span)>,
    indexed_modules: HashSet<LocalDefId>,
    prelude_bindings: HashMap<(Symbol, DefId), String>,
    import_leaves: HashMap<LocalDefId, crate::compiler::Import<'tcx>>,
    block_imports: HashMap<HirId, Vec<crate::compiler::Import<'tcx>>>,
    imports: HashMap<(LocalDefId, Symbol, DefId), Vec<LocalDefId>>,
    pub(crate) references: Vec<Reference>,
    pub(crate) parameters: HashMap<HirId, Option<Span>>,
    pub(crate) unattributed: usize,
}

impl<'a, 'tcx> Collector<'a, 'tcx> {
    pub(crate) fn new(tcx: TyCtxt<'tcx>, paths: &'a mut WorkspacePaths) -> Self {
        Self {
            names: Names::new(tcx),
            prelude_bindings: crate::compiler::prelude_bindings(tcx),
            tcx,
            paths,
            references: Vec::new(),
            macros_seen: HashMap::new(),
            declarations: Vec::new(),
            guarded: HashMap::new(),
            templates: Vec::new(),
            indexed_modules: HashSet::new(),
            import_leaves: HashMap::new(),
            block_imports: HashMap::new(),
            imports: HashMap::new(),
            parameters: HashMap::new(),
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
            && let ty::Alias(.., alias) = checked.kind()
        {
            return Some(crate::compiler::alias_id(alias.kind));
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
                    if let ty::Alias(.., alias) = *lowered.kind() {
                        return Some(crate::compiler::alias_id(alias.kind));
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
        let owner = id.owner.def_id;
        if matches!(self.tcx.hir_node_by_def_id(owner), Node::Item(item) if matches!(item.kind, ItemKind::Use(..)))
        {
            for (parent, node) in self
                .tcx
                .hir_parent_iter(self.tcx.local_def_id_to_hir_id(owner))
            {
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
        // All products of an expansion use the same import path, even
        // when the first generated item is private and never reached.
        let routes = std::mem::take(&mut self.macros_seen);
        for (index, target) in self.declarations.drain(..) {
            let hit = &mut self.references[index];
            hit.usage = crate::usage::declaration(self.tcx, target, |id| {
                if let Some((known, possible)) = routes.get(&id) {
                    hit.route.extend(known);
                    hit.possible_route.extend(possible);
                }
            });
        }
        let missing = crate::macro_sites::reconcile(
            self.tcx,
            sites,
            |id| routes.contains_key(&id),
            member,
            |id, def, span| self.record(id, def, span, "macro", Vec::new()),
        );
        // References are append-only until the sort, including those from reconciliation.
        let ids = self.templates.iter().filter_map(|&(index, id, site, _)| {
            (site.from_expansion() && self.references[index].kind != "macro").then_some(id)
        });
        sites.outputs(self.tcx, ids);
        // A macro can use the branch evidence of its own references.
        for marker in [false, true] {
            for &(index, id, site, original) in &self.templates {
                let r = &mut self.references[index];
                if (r.kind == "macro") != marker {
                    continue;
                }
                let key = crate::macro_sites::template(
                    self.tcx,
                    id,
                    (site, original),
                    r.kind,
                    &r.source_module,
                    sites,
                    self.paths,
                );
                r.occurrence.0 = key.template;
                r.substitution = key.direct;
                r.forwarded = key.forwarded;
                r.conditional = key.conditional;
            }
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
        let site = crate::macro_sites::occurrence_site(self.tcx, id, kind, span, &self.parameters);
        // The public position can outlive a change of type macro.
        let at = match kind {
            "api" | "api_hidden" => site,
            _ => span,
        };
        let expansion = at.macro_backtrace().find_map(|exp| exp.macro_def_id);
        let origin =
            expansion.map_or_else(|| "source".to_owned(), |def| definition_path(self.tcx, def));
        let origin_key = expansion.map_or(Identity::Plain, |def| self.names.evidence(def, &origin));
        let Some(location) = source_site(span) else {
            return;
        };
        let Some((file, line, column)) = self.paths.location(self.tcx.sess.source_map(), location)
        else {
            self.unattributed += 1;
            return;
        };
        let target = self.nominal(target);
        via.extend(crate::symbols::exported_macro(self.tcx, target));
        let target_module = crate::symbols::module_of(self.tcx, target);
        if self.tcx.is_foreign_item(target)
            && self.tcx.def_kind(self.tcx.parent(self.tcx.parent(target))) == DefKind::Mod
            && let Some(name) = self.tcx.opt_item_name(target)
        {
            via.push(format!("{target_module}::{name}"));
        }
        let target_unit = format!("{:?}", self.tcx.stable_crate_id(target.krate));
        if kind == "definition" || kind == "module" {
            self.declarations.push((self.references.len(), target));
        }
        let owner = self.source_owner(id);
        let source = definition_path(self.tcx, owner);
        let source_key = self.names.evidence(owner, &source);
        let resolved = target;
        let target = definition_path(self.tcx, target);
        let target_key = self.names.evidence(resolved, &target);
        let former_target = crate::symbols::add_type_paths(self.tcx, resolved, &target, &mut via);
        via.retain(|path| path != &target);
        via.sort();
        via.dedup();
        self.templates.push((self.references.len(), id, site, span));
        let unit = self.tcx.stable_crate_id(rustc_hir::def_id::LOCAL_CRATE);
        self.references.push(Reference {
            occurrence: (0, 0),
            substitution: None,
            forwarded: Vec::new(),
            conditional: Vec::new(),
            source,
            source_key,
            origin_unit: expansion.map(|id| format!("{:?}", self.tcx.stable_crate_id(id.krate))),
            target_key,
            origin_key,
            source_module: definition_path(self.tcx, self.tcx.parent_module(id).to_def_id()),
            target,
            target_module,
            target_unit,
            unit: format!("{unit:?}"),
            impl_trait: if kind == "construct" {
                self.construct_trait(id)
            } else {
                None
            },
            usage: None,
            categories: (
                crate::identity::category(self.tcx.def_kind(owner)),
                crate::identity::category(self.tcx.def_kind(resolved)),
            ),
            source_index: owner.index.as_u32(),
            target_index: resolved.index.as_u32(),
            module_index: self.tcx.parent_module(id).to_def_id().index.as_u32(),
            origin,
            import_leaf: None,
            restricted_trait: false,
            uncertain_parameter: false,
            route: Vec::new(),
            possible_route: Vec::new(),
            upstream: Vec::new(),
            exports: Vec::new(),
            via,
            former_target,
            os_export: crate::symbols::os_export(self.tcx, resolved),
            kind,
            file,
            line,
            column,
        });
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

    fn member(&mut self, id: HirId, def: LocalDefId, span: Span) {
        self.record(id, def.to_def_id(), span, "definition", Vec::new());
    }

    fn marker(&mut self, id: HirId, span: Span, kind: &'static str) {
        let before = self.references.len();
        self.record(id, id.owner.to_def_id(), span, kind, Vec::new());
        if matches!(kind, "unsafe" | "ffi")
            && let Some(reference) = self.references.get_mut(before)
        {
            reference.target = format!("@{kind}");
            reference.target_key = Identity::Plain;
            // The owner describes the source, never a route to a marker.
            reference.via.clear();
            reference.former_target = None;
            reference.os_export = None;
        }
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
