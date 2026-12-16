// Keep rustc import and type queries together for compiler upgrades.
pub(crate) use rustc_attr_ir::LangItem;
pub(crate) use rustc_middle::middle::resolve::{ModChild, Reexport};

use rustc_hir::def::{DefKind, Namespace, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId, ItemKind, UseKind};
use rustc_middle::ty::{self, TyCtxt};
use rustc_span::{Ident, Symbol, kw};
use std::collections::HashMap;

pub(crate) fn constant(kind: DefKind) -> bool {
    matches!(kind, DefKind::Const | DefKind::AssocConst)
}

pub(crate) fn cfg_attr(attrs: &[hir::Attribute]) -> bool {
    hir::find_attr!(attrs, CfgAttrTrace(..))
}

pub(crate) fn conditional(attrs: &[hir::Attribute]) -> bool {
    cfg_attr(attrs) || hir::find_attr!(attrs, CfgTrace(..))
}

pub(crate) fn alias_id(kind: ty::AliasTyKind<'_>) -> DefId {
    match kind {
        ty::AliasTyKind::Projection { def_id }
        | ty::AliasTyKind::Inherent { def_id }
        | ty::AliasTyKind::Opaque { def_id }
        | ty::AliasTyKind::Free { def_id } => def_id,
    }
}

// A bound argument cannot be passed to Instance::try_resolve as a free
// parameter. Keep the declared target in that case.
pub(crate) fn function(ty: ty::Ty<'_>) -> Option<(DefId, Option<ty::GenericArgsRef<'_>>)> {
    let ty::FnDef(def, args) = *ty.kind() else {
        return None;
    };
    Some((def, args.no_bound_vars()))
}

#[derive(Clone)]
pub(crate) struct Import<'tcx> {
    pub id: HirId,
    pub def: LocalDefId,
    pub path: &'tcx hir::UsePath<'tcx>,
    pub alias: Option<Ident>,
    pub prefix: Vec<&'tcx hir::PathSegment<'tcx>>,
}

impl Import<'_> {
    pub fn inputs(&self) -> impl Iterator<Item = rustc_span::Span> {
        self.prefix
            .iter()
            .copied()
            .chain(self.path.segments)
            .map(|s| s.ident.span)
            .chain(self.alias.map(|a| a.span))
    }

    pub fn label(&self, ns: Option<Namespace>) -> String {
        let name = self.alias.as_ref().map_or("*", |alias| alias.name.as_str());
        let namespace = match ns {
            Some(Namespace::TypeNS) => "type",
            Some(Namespace::ValueNS) => "value",
            Some(Namespace::MacroNS) => "macro",
            None => "other",
        };
        format!("{namespace} {name}")
    }
}

// Rust 1.100 keeps intermediate prefixes on the use tree. HIR parent
// links can jump straight to the root and lose a module such as "mem"
// in std::{mem::{forget as dispose}}.
pub(crate) fn imports<'tcx>(item: &'tcx hir::Item<'tcx>) -> Vec<Import<'tcx>> {
    fn collect<'tcx>(
        tree: &hir::UseTree<'tcx>,
        id: HirId,
        def: LocalDefId,
        prefix: &mut Vec<&'tcx hir::PathSegment<'tcx>>,
        out: &mut Vec<Import<'tcx>>,
    ) {
        let alias = match tree.kind {
            // A bare terminal self binds the preceding name. Retain the
            // location of the leaf and honor explicit renames.
            UseKind::Single(name) if name.name == rustc_span::kw::SelfLower => Some(
                prefix
                    .last()
                    .map_or(name, |s| Ident::new(s.ident.name, name.span)),
            ),
            UseKind::Single(name) => Some(name),
            UseKind::Glob => None,
            UseKind::Nested { items } => {
                let start = prefix.len();
                prefix.extend(tree.prefix.segments);
                for (child, child_id, child_def) in items {
                    collect(child, *child_id, *child_def, prefix, out);
                }
                prefix.truncate(start);
                return;
            }
        };
        out.push(Import {
            id,
            def,
            path: tree.prefix,
            alias,
            prefix: prefix.clone(),
        });
    }
    let mut out = Vec::new();
    if let ItemKind::Use(tree) = &item.kind {
        collect(
            tree,
            item.hir_id(),
            item.owner_id.def_id,
            &mut Vec::new(),
            &mut out,
        );
    }
    out
}

// A reference can precede its block import. Index a grouped import on
// first use so each reference does not visit all its sibling leaves.
pub(crate) fn imported<'tcx>(
    tcx: TyCtxt<'tcx>,
    def: LocalDefId,
    index: &mut HashMap<LocalDefId, Import<'tcx>>,
) -> Option<Import<'tcx>> {
    if !index.contains_key(&def) {
        let owner = tcx.local_def_id_to_hir_id(def).owner;
        let hir::Node::Item(item) = tcx.hir_node_by_def_id(owner.def_id) else {
            return None;
        };
        index.extend(imports(item).into_iter().map(|leaf| (leaf.def, leaf)));
    }
    index.get(&def).cloned()
}

// rustc leaves "super" segments unresolved. Use its enclosing modules
// to collapse any leading "self::super::..." to one resolved parent.
pub(crate) fn path_root(
    tcx: TyCtxt<'_>,
    id: HirId,
    segments: &mut Vec<&hir::PathSegment<'_>>,
) -> Option<DefId> {
    let first = segments.first()?;
    let start = usize::from(first.ident.name == kw::SelfLower);
    let count = segments[start..]
        .iter()
        .take_while(|s| s.ident.name == kw::Super)
        .count();
    if count == 0 {
        return first.res.opt_def_id();
    }
    let mut module = tcx.parent_module(id);
    for _ in 0..count {
        module = tcx.parent_module_from_def_id(module.to_local_def_id());
    }
    segments.drain(..start + count - 1);
    Some(module.to_def_id())
}

// A textual macro_rules definition precedes a same-name import.
pub(crate) fn textual_macro(tcx: TyCtxt<'_>, id: HirId, name: Symbol, target: DefId) -> bool {
    if !target.is_local() || tcx.opt_item_name(target) != Some(name) {
        return false;
    }
    let mut anchor = target;
    while let Some(parent) = tcx.opt_parent(anchor) {
        let mut child = id.owner.to_def_id();
        while let Some(scope) = tcx.opt_parent(child) {
            if scope == parent {
                // Siblings from the same expansion can share a call site.
                // HIR keeps their expanded order, including forwarded items.
                if tcx.def_kind(parent) == DefKind::Mod
                    && [anchor, child]
                        .iter()
                        .any(|&d| tcx.expn_that_defined(d) != rustc_span::ExpnId::root())
                {
                    let module = tcx.parent_module_from_def_id(anchor.expect_local());
                    let items = tcx.hir_get_module(module).0.item_ids;
                    let index = |id| items.iter().position(|i| i.owner_id.to_def_id() == id);
                    if let (Some(a), Some(b)) = (index(anchor), index(child)) {
                        return a < b;
                    }
                }
                return tcx.def_span(anchor).source_callsite().lo()
                    < tcx.def_span(child).source_callsite().lo();
            }
            child = scope;
        }
        // Only #[macro_use] extends textual scope past a module.
        if tcx.def_kind(parent) != DefKind::Mod
            || !rustc_hir::find_attr!(tcx, parent, MacroUse { .. })
        {
            break;
        }
        anchor = parent;
    }
    false
}

// Block items take precedence over the enclosing module. Macro paths
// have no HIR segments, so their first component can name a local module.
pub(crate) fn block_bindings<'tcx>(
    tcx: TyCtxt<'tcx>,
    scope: HirId,
    name: Symbol,
    target: Option<DefId>,
    index: &mut HashMap<HirId, Vec<Import<'tcx>>>,
) -> Vec<(LocalDefId, DefId)> {
    let module = tcx.parent_module(scope).to_local_def_id();
    let selected = |d| target.map_or_else(|| tcx.def_kind(d) == DefKind::Mod, |t| t == d);
    for (_, node) in tcx.hir_parent_iter(scope) {
        if matches!(node, hir::Node::Item(item) if matches!(item.kind, ItemKind::Mod(..))) {
            break;
        }
        let hir::Node::Block(block) = node else {
            continue;
        };
        let items = || {
            block.stmts.iter().filter_map(|stmt| match stmt.kind {
                hir::StmtKind::Item(id) => Some(tcx.hir_item(id)),
                _ => None,
            })
        };
        if target.is_none()
            && let Some(item) =
                items().find(|i| matches!(i.kind, ItemKind::Mod(m, _) if m.name == name))
        {
            return vec![(item.owner_id.def_id, item.owner_id.to_def_id())];
        }
        let imports = index
            .entry(block.hir_id)
            .or_insert_with(|| items().flat_map(imports).collect());
        let mut globs = Vec::new();
        for &Import {
            path, def, alias, ..
        } in imports.iter()
        {
            if let Some(alias) = alias {
                if alias.name == name
                    && let Some(d) = path
                        .res
                        .present_items()
                        .filter_map(|r| r.opt_def_id())
                        .find(|d| selected(*d))
                {
                    return vec![(def, d)];
                }
            } else if let Some(origin) = path.res.present_items().find_map(|r| r.opt_def_id())
                && let Some(child) = children(tcx, origin).iter().find(|c| {
                    c.ident.name == name
                        && c.res.opt_def_id().is_some_and(selected)
                        && c.vis.is_accessible_from(module, tcx)
                })
            {
                globs.push((def, child.res.opt_def_id().unwrap()));
            }
        }
        if !globs.is_empty() {
            return globs;
        }
    }
    Vec::new()
}

// Match the actual --extern artifact, including renamed dependencies.
// The macro definition can belong to a different crate than the export.
fn extern_root(tcx: TyCtxt<'_>, name: &str) -> Option<DefId> {
    let entry = tcx.sess.opts.externs.get(name).filter(|e| e.add_prelude)?;
    let mut matches = tcx.crates(()).iter().filter(|&&krate| {
        let paths = tcx.crate_extern_paths(krate);
        entry.files().is_some_and(|mut files| {
            files.any(|p| {
                paths.contains(&p.original().as_path())
                    || paths.contains(&p.canonicalized().as_path())
            })
        })
    });
    let root = matches.next()?.as_def_id();
    matches.next().is_none().then_some(root)
}

// Macro invocations leave no HIR path. Require a module at each
// prefix and the exact resolved macro at the end of the path.
pub(crate) fn macro_bindings<'tcx>(
    tcx: TyCtxt<'tcx>,
    scope: LocalDefId,
    root: Option<DefId>,
    path: &str,
    target: DefId,
    call: rustc_span::Span,
) -> Option<Vec<&'tcx ModChild>> {
    let mut module = root.unwrap_or(scope.to_def_id());
    let mut links = Vec::new();
    let mut parts = path.split("::").enumerate().peekable();
    while let Some((i, name)) = parts.next() {
        match name {
            "$crate" if !call.ctxt().outer_expn_data().macro_def_id?.is_local() => return None,
            "crate" | "$crate" => module = hir::def_id::CRATE_DEF_ID.to_def_id(),
            "" if call.is_rust_2015() => module = hir::def_id::CRATE_DEF_ID.to_def_id(),
            "" => module = extern_root(tcx, parts.next()?.1)?,
            "self" => (),
            "super" => {
                module = tcx
                    .parent_module_from_def_id(module.as_local()?)
                    .to_def_id()
            }
            _ => {
                let leaf = parts.peek().is_none();
                let child = children(tcx, module).iter().find(|c| {
                    c.ident.name.as_str() == name
                        && c.res.opt_def_id().is_some_and(|d| {
                            if leaf {
                                d == target
                            } else {
                                tcx.def_kind(d) == DefKind::Mod
                            }
                        })
                });
                if i == 0 && root.is_none() && !leaf && child.is_none() {
                    module = extern_root(tcx, name)?;
                    continue;
                }
                let child = child?;
                if !module.is_local() && !child.vis.is_public() {
                    return None;
                }
                links.push(child);
                module = child.res.opt_def_id()?;
            }
        }
    }
    Some(links)
}

// A rename only describes the first hop. Each producer supplies the
// spelling for the next one, including on rustc versions that retain
// multiple links in downstream metadata.
pub(crate) fn direct(child: &ModChild) -> Option<Reexport> {
    child.reexport_chain.first().copied()
}

pub(crate) fn children<'tcx>(tcx: TyCtxt<'tcx>, module: DefId) -> &'tcx [ModChild] {
    match module.as_local() {
        Some(local) => tcx.module_children_local(local),
        None => tcx.module_children(module),
    }
}

pub(crate) fn prelude_bindings(tcx: TyCtxt<'_>) -> HashMap<(Symbol, DefId), String> {
    let mut prelude_bindings = HashMap::new();
    for item_id in tcx.hir_root_module().item_ids {
        let item = tcx.hir_item(*item_id);
        if !hir::find_attr!(tcx.hir_attrs(item.hir_id()), PreludeImport) {
            continue;
        }
        if let Some(Import {
            path, alias: None, ..
        }) = imports(item).first()
        {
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
            for child in children(tcx, module) {
                if let Some(def) = child.res.opt_def_id() {
                    prelude_bindings.insert(
                        (child.ident.name, def),
                        format!("{prefix}::{}", child.ident.name),
                    );
                }
            }
        }
    }
    prelude_bindings
}

// Use the instantiated clause only when rustc can tie it to this written bound.
pub(crate) fn written_clause<'tcx>(
    tcx: TyCtxt<'tcx>,
    owner: DefId,
    trait_id: DefId,
    position: rustc_span::Span,
) -> Option<ty::Clause<'tcx>> {
    let item = tcx.def_kind(owner) == DefKind::AssocTy && tcx.trait_of_assoc(owner).is_some();
    let clauses = if item {
        tcx.explicit_item_bounds(owner).skip_binder()
    } else {
        tcx.explicit_clauses_of(owner).clauses
    };
    let mut matches = clauses.iter().filter_map(|&(clause, span)| {
        (span == position && clause.as_trait_clause()?.def_id() == trait_id).then_some(clause)
    });
    let first = matches.next()?;
    // A concrete where subject is a separate public position. Substituting
    // that subject into each predicate would count it again through Self.
    let subject = first.as_trait_clause()?.skip_binder().self_ty();
    let declared = item && matches!(subject.kind(), ty::Alias(.., a) if alias_id(a.kind) == owner);
    ((declared || matches!(subject.kind(), ty::Param(_))) && matches.all(|c| c == first))
        .then_some(first)
}

pub(crate) fn trait_target(tcx: TyCtxt<'_>, id: DefId) -> Option<DefId> {
    let lang = tcx.lang_items();
    let implicit = [
        lang.sized_trait(),
        lang.meta_sized_trait(),
        lang.pointee_sized_trait(),
    ];
    (!implicit.contains(&Some(id))).then_some(id)
}
