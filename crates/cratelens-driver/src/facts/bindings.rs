use super::{Collector, Export};
use crate::compiler::{self, Reexport};
use crate::symbols::definition_path;
use rustc_hir::def::{DefKind, Namespace, Res};
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_hir::{self as hir, HirId};
use rustc_span::{Symbol, kw};
use std::collections::HashSet;

impl<'tcx> Collector<'_, 'tcx> {
    // The expansion stores the spelling chosen by rustc. Follow only
    // bindings that lead to its resolved macro, never another alias of it.
    pub(super) fn macro_route(
        &mut self,
        id: HirId,
        path: Symbol,
        target: DefId,
        call: rustc_span::Span,
        index: usize,
    ) -> (super::Route, super::Route) {
        let module = self.tcx.parent_module(id).to_local_def_id();
        let mut imports = Vec::new();
        let mut parts = path.as_str().splitn(2, "::");
        let name = Symbol::intern(parts.next().unwrap());
        let tail = parts.next();
        if tail.is_none() && compiler::textual_macro(self.tcx, id, name, target) {
            return Default::default();
        }
        let mut roots = if name.is_path_segment_keyword() {
            Vec::new()
        } else {
            compiler::block_bindings(
                self.tcx,
                id,
                name,
                tail.is_none().then_some(target),
                &mut self.block_imports,
            )
        };
        // The glob map records names, not namespaces. More than one
        // matching leaf can still be used for different purposes.
        if roots.len() > 1 {
            let used = &self.tcx.resolutions(()).glob_map;
            let active = |(def, _): &(LocalDefId, DefId)| {
                used.get(def).is_some_and(|names| names.contains(&name))
            };
            if roots.iter().any(active) {
                roots.retain(active);
            }
        }
        let ambiguous = roots.len() > 1;
        if let Some(tail) = tail {
            let (start, suffix) = match roots.first() {
                Some((_, first)) => {
                    let Some(local) = first.as_local() else {
                        return Default::default();
                    };
                    (local, tail)
                }
                None => (module, path.as_str()),
            };
            let Some(bindings) = compiler::macro_bindings(self.tcx, start, suffix, target, call)
            else {
                return Default::default();
            };
            for binding in bindings {
                self.follow(binding, "", &mut imports, &mut Vec::new());
            }
        } else if roots.is_empty() {
            roots.extend(
                self.module_imports(module, name, target)
                    .into_iter()
                    .map(|def| (def, target)),
            );
        }
        imports.extend(
            roots
                .into_iter()
                .map(|(leaf, def)| (leaf, name, def, String::new())),
        );
        let mut seen = HashSet::new();
        self.trace_imports(imports, &mut seen, &mut Vec::new(), &mut Vec::new());
        let hit = &mut self.references[index];
        hit.import_route(self.tcx, seen.into_iter());
        if ambiguous {
            hit.possible_route = std::mem::take(&mut hit.route);
        }
        (hit.route.clone(), hit.possible_route.clone())
    }

    fn import_chain(&mut self, scope: HirId, name: Symbol, target: DefId) -> Vec<LocalDefId> {
        let module = self.tcx.parent_module(scope).to_local_def_id();
        match compiler::block_bindings(self.tcx, scope, name, Some(target), &mut self.block_imports)
            .as_slice()
        {
            [(leaf, _)] => vec![*leaf],
            [] => self.module_imports(module, name, target),
            _ => {
                self.unattributed += 1;
                Vec::new()
            }
        }
    }

    fn module_imports(
        &mut self,
        module: LocalDefId,
        name: Symbol,
        target: DefId,
    ) -> Vec<LocalDefId> {
        if self.indexed_modules.insert(module) {
            for binding in self.tcx.module_children_local(module) {
                if let Some(id) = binding.res.opt_def_id()
                    && let Some(reexport) = compiler::direct(binding)
                    && let Some(import) = reexport.id().and_then(|item| item.as_local())
                {
                    self.imports
                        .entry((module, binding.ident.name, id))
                        .or_default()
                        .push(import);
                }
            }
        }
        self.imports
            .get(&(module, name, target))
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn binding_key(&self, id: DefId, namespace: Option<Namespace>) -> String {
        format!("{:?}/{namespace:?}", self.tcx.def_path_hash(id))
    }

    pub(super) fn upstream_bindings(
        &self,
        child: &compiler::ModChild,
        tail: &str,
    ) -> Vec<(String, String)> {
        let mut links = Vec::new();
        let name = child.ident.name;
        let ns = child.res.ns();
        // Some rustc versions retain named links beyond the first crate.
        // Use those exact IDs even if an intermediate crate was not scanned.
        // A later glob needs an earlier spelling that a rename can erase.
        let mut same_name = true;
        for &link in &child.reexport_chain {
            match link {
                Reexport::Single(id) => {
                    links.push((self.binding_key(id, ns), tail.to_owned()));
                    same_name = false;
                }
                Reexport::Glob(id) if same_name => {
                    links.push((
                        self.binding_key(id, Some(Namespace::TypeNS)),
                        format!("::{name}{tail}"),
                    ));
                    links.push((
                        format!("{}/{name}", self.binding_key(id, ns)),
                        tail.to_owned(),
                    ));
                }
                _ => same_name = false,
            }
        }
        links
    }

    pub(super) fn glob_members(
        &self,
        import: &compiler::Import<'tcx>,
        origin: DefId,
    ) -> Vec<Export> {
        if import.alias.is_some() || self.tcx.def_kind(origin) != DefKind::Mod {
            return vec![];
        }
        let id = import.def.to_def_id();
        let dest = self.tcx.parent_module(import.id).to_local_def_id();
        let exported: HashSet<_> = self
            .tcx
            .module_children_local(dest)
            .iter()
            .filter(|c| c.vis.is_public() && compiler::direct(c).and_then(|r| r.id()) == Some(id))
            .map(|c| (c.ident.name, c.res))
            .collect();
        let children = compiler::children(self.tcx, origin);
        let mut links = Vec::new();
        for child in children {
            let name = child.ident.name;
            if !exported.contains(&(name, child.res)) {
                continue;
            }
            let ns = child.res.ns();
            if !child.reexport_chain.is_empty() {
                links.push(Export {
                    key: format!("{}/{name}", self.binding_key(id, ns)),
                    paths: Vec::new(),
                    upstream: self.upstream_bindings(child, ""),
                });
            }
        }
        links.sort();
        links.dedup();
        links
    }

    fn follow(
        &self,
        binding: &compiler::ModChild,
        tail: &str,
        imports: &mut Vec<(LocalDefId, Symbol, DefId, String)>,
        upstream: &mut Vec<(String, String)>,
    ) {
        let Some(selected) = binding.res.opt_def_id() else {
            return;
        };
        let name = binding.ident.name;
        if let Some(link) = compiler::direct(binding) {
            if let Some(local) = link.id().and_then(|d| d.as_local()) {
                imports.push((local, name, selected, tail.to_owned()));
            } else {
                upstream.extend(self.upstream_bindings(binding, tail));
            }
        }
    }

    pub(super) fn provenance(
        &mut self,
        path: &hir::Path<'tcx>,
        prefix: &[&'tcx hir::PathSegment<'tcx>],
        id: HirId,
        seen: &mut HashSet<LocalDefId>,
        upstream: &mut Vec<(String, String)>,
    ) -> Vec<String> {
        let mut segments = prefix.to_vec();
        segments.extend(path.segments);
        if segments.len() > 1
            && segments
                .last()
                .is_some_and(|s| s.ident.name == kw::SelfLower)
        {
            segments.pop();
        }
        let scope = compiler::path_scope(self.tcx, id, &mut segments);
        let root = compiler::path_root(self.tcx, id, &mut segments);
        let Some((first, rest)) = segments.split_first() else {
            return Vec::new();
        };
        let suffix = rest
            .iter()
            .map(|s| format!("::{}", s.ident.name))
            .collect::<String>();
        let mut via = Vec::new();
        // Each resolved intermediate prefix can preserve a facade (e.g. std) that
        // the terminal definition no longer names (e.g. core::mem::drop).
        let definitions = std::iter::once(root).chain(rest.iter().map(|s| s.res.opt_def_id()));
        for (index, def) in definitions.enumerate() {
            if let Some(def) = def {
                let mut name = definition_path(self.tcx, self.nominal(def));
                for child in &segments[index + 1..] {
                    name.push_str("::");
                    name.push_str(child.ident.name.as_str());
                }
                via.push(name);
            }
        }
        let first_def = if rest.is_empty() {
            path.res.opt_def_id().or(root)
        } else {
            root
        };
        let Some(first_def) = first_def else {
            return via;
        };
        let mut imports: Vec<_> = scope
            .into_iter()
            .flat_map(|scope| self.import_chain(scope, first.ident.name, first_def))
            .map(|import| (import, first.ident.name, first_def, suffix.clone()))
            .collect();
        if imports.is_empty()
            && scope == Some(id)
            && let Some(binding) = self.prelude_bindings.get(&(first.ident.name, first_def))
            && !self
                .tcx
                .hir_parent_iter(id)
                .any(|(parent, _)| hir::find_attr!(self.tcx.hir_attrs(parent), NoImplicitPrelude))
        {
            via.push(format!("{binding}{suffix}"));
        }
        // Resolve the named child of each module prefix. The facade along a
        // qualified path may introduce an alias even when the caller imports nothing.
        let mut parent = Some(first_def);
        for (index, child) in rest.iter().enumerate() {
            let Some(module) = parent.filter(|def| self.tcx.def_kind(*def) == DefKind::Mod) else {
                break;
            };
            let bindings = compiler::children(self.tcx, module);
            let expected = if index + 1 == rest.len() {
                path.res.opt_def_id().or_else(|| child.res.opt_def_id())
            } else {
                child.res.opt_def_id()
            };
            let binding = bindings.iter().find(|binding| {
                binding.ident.name == child.ident.name
                    && binding
                        .res
                        .opt_def_id()
                        .is_some_and(|def| expected.is_none_or(|expected| def == expected))
            });
            parent = binding.and_then(|b| b.res.opt_def_id()).or(expected);
            if let Some(binding) = binding {
                let tail = rest[index + 1..]
                    .iter()
                    .map(|s| format!("::{}", s.ident.name))
                    .collect::<String>();
                self.follow(binding, &tail, &mut imports, upstream);
            }
        }
        self.trace_imports(imports, seen, upstream, &mut via);
        via
    }

    // Only the child chosen by the glob can contribute a producer.
    // Following its leaf also accounts for aliases in an earlier prefix.
    pub(super) fn glob_route(
        &mut self,
        child: &compiler::ModChild,
        member: DefId,
    ) -> HashSet<LocalDefId> {
        let mut seen = HashSet::new();
        if let Some(leaf) = child.reexport_chain.get(1).and_then(|r| r.id()?.as_local()) {
            let imports = vec![(leaf, child.ident.name, member, String::new())];
            self.trace_imports(imports, &mut seen, &mut Vec::new(), &mut Vec::new());
        }
        seen
    }

    pub(super) fn trace_imports(
        &mut self,
        mut imports: Vec<(LocalDefId, Symbol, DefId, String)>,
        seen: &mut HashSet<LocalDefId>,
        upstream: &mut Vec<(String, String)>,
        via: &mut Vec<String>,
    ) {
        while let Some((import, name, selected, suffix)) = imports.pop() {
            if !seen.insert(import) {
                continue;
            }
            if let Some(compiler::Import {
                id,
                path: imported,
                prefix,
                alias,
                ..
            }) = compiler::imported(self.tcx, import, &mut self.import_leaves)
            {
                // An unqualified name can denote the same module use as
                // self::name. Block bindings have no module path.
                if self.tcx.def_kind(self.tcx.parent(id.owner.to_def_id())) == DefKind::Mod {
                    let module = definition_path(self.tcx, self.tcx.parent_module(id).to_def_id());
                    via.push(format!("{module}::{name}{suffix}"));
                }
                if alias.is_none() {
                    for module in imported
                        .res
                        .present_items()
                        .filter_map(|r| r.opt_def_id())
                        .filter(|def| self.tcx.def_kind(*def) == DefKind::Mod)
                    {
                        let children = compiler::children(self.tcx, module);
                        // A glob may introduce both a type and a function with the
                        // same name. Follow the segment's exact definition before
                        // folding constructors into the nominal type.
                        for binding in children.iter().filter(|b| {
                            b.ident.name == name && b.res.opt_def_id() == Some(selected)
                        }) {
                            self.follow(binding, &suffix, &mut imports, upstream);
                        }
                    }
                }
                let suffix = if alias.is_none() {
                    format!("::{name}{suffix}")
                } else {
                    suffix.clone()
                };
                for res in imported.res.present_items() {
                    if alias.is_some() && res.opt_def_id() != Some(selected) {
                        continue;
                    }
                    let imported = hir::Path {
                        span: imported.span,
                        res,
                        segments: imported.segments,
                    };
                    let mut earlier = Vec::new();
                    via.extend(
                        self.provenance(&imported, &prefix, id, seen, &mut earlier)
                            .into_iter()
                            .map(|prefix| prefix + &suffix),
                    );
                    upstream.extend(earlier.into_iter().map(|(id, tail)| (id, tail + &suffix)));
                }
            }
        }
    }

    pub(super) fn path_target(
        &self,
        path: &hir::Path<'tcx>,
        id: HirId,
    ) -> Option<(DefId, rustc_span::Span, &'static str)> {
        let (category, target) = match path.res {
            Res::Def(category, target) => (category, target),
            Res::SelfTyAlias { alias_to, .. } | Res::SelfCtor(alias_to) => {
                let adt = self
                    .tcx
                    .type_of(alias_to)
                    .instantiate_identity()
                    .skip_norm_wip()
                    .ty_adt_def()?;
                (self.tcx.def_kind(adt.did()), adt.did())
            }
            _ => return None,
        };
        if matches!(
            category,
            DefKind::TyParam | DefKind::LifetimeParam | DefKind::ConstParam
        ) {
            return None;
        }
        let mut span = path.segments.last().map_or(path.span, |s| s.ident.span);
        // A generated segment can point into the macro definition, even for
        // local macros. The HIR node at the same byte range retains the call site.
        if span.ctxt().is_root() {
            let node = self.tcx.hir_span_with_body(id);
            if node.source_equal(span) && !node.ctxt().is_root() {
                span = node;
            }
        }
        let inferred_kind = match category {
            DefKind::Trait | DefKind::TraitAlias => "trait",
            DefKind::TyAlias
            | DefKind::Struct
            | DefKind::Enum
            | DefKind::Union
            | DefKind::AssocTy => "type",
            _ => "value",
        };
        Some((target, span, inferred_kind))
    }
}
