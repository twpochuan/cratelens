//! Portable declaration evidence, independent of compiler session ordinals.
//! Selectors keep the original paths. Only the private graph uses DefIndex.
use crate::symbols::definition_path;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LOCAL_CRATE};
use rustc_middle::ty::{self, GenericArgKind, Ty, TyCtxt};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Clone, Default, Serialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Identity {
    #[default]
    Plain,
    Named(String),
    Linked(Box<(String, Vec<String>)>),
    Shadowed(String),
    Unproven,
}

impl Identity {
    pub fn plain(&self) -> bool {
        matches!(self, Self::Plain)
    }

    pub fn imported(&self, source: &str, label: &str) -> Self {
        let owner = match self {
            Self::Plain => source,
            Self::Named(owner) => owner,
            Self::Linked(link) => {
                return Self::Linked(Box::new((
                    format!("{}::{{use {label}}}", link.0),
                    link.1.clone(),
                )));
            }
            Self::Shadowed(_) | Self::Unproven => return Self::Unproven,
        };
        Self::Named(format!("{owner}::{{use {label}}}"))
    }
}

// Keep the declaration kind separate from the operation (a read, call,
// import, etc.). Rust permits a type and function with the same name.
pub(crate) fn category(kind: DefKind) -> &'static str {
    match kind {
        DefKind::Mod => "mod",
        DefKind::Struct => "struct",
        DefKind::Union => "union",
        DefKind::Enum => "enum",
        DefKind::Variant => "variant",
        DefKind::Trait => "trait",
        DefKind::TyAlias => "alias",
        DefKind::TraitAlias => "trait-alias",
        DefKind::ForeignTy => "foreign",
        DefKind::AssocTy => "assoc-type",
        DefKind::AssocFn => "method",
        DefKind::Fn => "fn",
        DefKind::Static { .. } => "static",
        DefKind::Field => "field",
        DefKind::Macro(..) => "macro",
        DefKind::Use => "use",
        DefKind::ExternCrate => "crate",
        DefKind::Impl { .. } => "impl",
        k if crate::compiler::constant(k) => "const",
        _ => "unknown",
    }
}

// The local HIR can expose both namesakes. Imported metadata can
// expose only the suffixed one. Neither ordinal identifies a grant.
fn shadowed(tcx: TyCtxt<'_>, id: DefId, name: rustc_span::Symbol) -> Identity {
    let parent = tcx.parent(id);
    let module = definition_path(tcx, parent);
    if !anonymous(&module) {
        Identity::Shadowed(format!("{module}::{name}"))
    } else {
        Identity::Unproven
    }
}

pub(crate) struct Names<'tcx> {
    tcx: TyCtxt<'tcx>,
    known: HashMap<DefId, Identity>,
}

impl<'tcx> Names<'tcx> {
    pub fn new(tcx: TyCtxt<'tcx>) -> Self {
        // A macro_rules definition can shadow an earlier one in the
        // same module. Even the first, unsuffixed name is ambiguous.
        let mut macros = HashMap::new();
        let mut known = HashMap::new();
        for id in tcx.hir_crate_items(()).definitions() {
            if matches!(tcx.def_kind(id), DefKind::Macro(..))
                && let Some(name) = tcx.opt_item_name(id.to_def_id())
                && let Some(other) = macros.insert((tcx.parent(id.to_def_id()), name), id)
            {
                let key = shadowed(tcx, id.to_def_id(), name);
                known.insert(other.to_def_id(), key.clone());
                known.insert(id.to_def_id(), key);
            }
        }
        Self { tcx, known }
    }

    pub fn evidence(&mut self, id: DefId, raw: &str) -> Identity {
        if let Some(key) = self.known.get(&id) {
            return key.clone();
        }
        let result = if category(self.tcx.def_kind(id)) == "unknown" {
            Identity::Unproven
        } else if anonymous(raw) {
            self.declaration(id).unwrap_or(Identity::Unproven)
        } else {
            match self.scopes(id) {
                None => Identity::Unproven,
                Some(prefix) if self.external_homonym(id) => {
                    Identity::Named(format!("extern({prefix}{raw})"))
                }
                Some(prefix) if prefix.is_empty() => Identity::Plain,
                Some(prefix) => Identity::Named(format!("{prefix}{raw}")),
            }
        };
        self.known.insert(id, result.clone());
        result
    }

    // rustc numbers same-name items in anonymous blocks, leaving the first
    // unsuffixed. Its name can move to a different branch after an edit.
    // Check declaration ancestors, not the blocks containing ordinary calls.
    fn scopes(&self, id: DefId) -> Option<String> {
        let mut node = id;
        let mut scope = String::new();
        let mut depth = 0;
        while let Some(parent) = self.tcx.opt_parent(node) {
            let kind = self.tcx.def_kind(parent);
            if kind != DefKind::Mod {
                if !matches!(
                    kind,
                    DefKind::Trait
                        | DefKind::Struct
                        | DefKind::Enum
                        | DefKind::Variant
                        | DefKind::Union
                ) {
                    return None;
                }
                let label = category(kind);
                scope.push_str(&format!("{{{depth}:{label}}}"));
            }
            node = parent;
            depth += 1;
        }
        Some(scope)
    }

    fn external_homonym(&self, id: DefId) -> bool {
        !id.is_local() && self.tcx.crate_name(id.krate) == self.tcx.crate_name(LOCAL_CRATE)
    }

    fn named(&self, id: DefId) -> Option<String> {
        let name = definition_path(self.tcx, id);
        if anonymous(&name) {
            return None;
        }
        let name = self.scopes(id)? + &name;
        // A package can have both a library and a binary with the same crate name.
        if self.external_homonym(id) {
            return Some(format!("extern({name})"));
        }
        Some(name)
    }

    fn module(&self, item: DefId) -> Option<String> {
        let scope = self.tcx.opt_parent(item)?;
        if self.tcx.def_kind(scope) != DefKind::Mod {
            return None;
        }
        self.named(scope)
    }

    fn declaration(&self, id: DefId) -> Option<Identity> {
        let tcx = self.tcx;
        if matches!(tcx.def_kind(id), DefKind::Macro(..)) {
            return Some(shadowed(tcx, id, tcx.opt_item_name(id)?));
        }
        if tcx.def_kind(id) == DefKind::Use {
            return self.module(id).map(Identity::Named);
        }
        if tcx.is_foreign_item(id) {
            let module = self.module(tcx.parent(id))?;
            let kind = match tcx.def_kind(id) {
                DefKind::Fn => "fn",
                DefKind::Static { .. } => "static",
                DefKind::ForeignTy => "type",
                _ => return None,
            };
            return Some(Identity::Named(format!(
                "{module}::{{extern {kind}}}::{}",
                tcx.opt_item_name(id)?
            )));
        }
        let block = matches!(tcx.def_kind(id), DefKind::Impl { .. });
        let implementation = if block { id } else { tcx.impl_of_assoc(id)? };
        let module = self.module(implementation)?;
        let receiver = tcx
            .type_of(implementation)
            .instantiate_identity()
            .skip_norm_wip();
        // A short alias can expand to an exponentially large tuple.
        let mut key = Shape {
            names: self,
            text: String::new(),
            units: Vec::new(),
            remaining: 256,
        };
        key.push(&format!("{module}::{{impl "))?;
        key.ty(receiver)?;
        if let Some(tr) = tcx.impl_opt_trait_ref(implementation) {
            let tr = tr.instantiate_identity().skip_norm_wip();
            key.push(" as ")?;
            key.nominal(tr.def_id)?;
            key.args(tr.args.iter().skip(1))?;
        } else if block {
            // Multiple inherent impl blocks may share a self type.
            return None;
        }
        if block {
            key.push("}")?;
        } else {
            let kind = match tcx.def_kind(id) {
                DefKind::AssocFn => "fn",
                DefKind::AssocTy => "type",
                kind if crate::compiler::constant(kind) => "const",
                _ => return None,
            };
            key.push(&format!(" {kind}}}::{}", tcx.opt_item_name(id)?))?;
        }
        Some(if key.units.is_empty() {
            Identity::Named(key.text)
        } else {
            Identity::Linked(Box::new((key.text, key.units)))
        })
    }
}

// Encode only declaration arguments. Never expand fields, evaluate user
// constants or persist compiler debug text as a reviewed identity.
struct Shape<'a, 'tcx> {
    names: &'a Names<'tcx>,
    text: String,
    units: Vec<String>,
    remaining: usize,
}

impl<'tcx> Shape<'_, 'tcx> {
    fn push(&mut self, s: &str) -> Option<()> {
        if self.text.len() + s.len() > 4096 {
            return None;
        }
        self.text.push_str(s);
        Some(())
    }

    fn nominal(&mut self, id: DefId) -> Option<()> {
        let tcx = self.names.tcx;
        if !id.is_local()
            && !tcx
                .used_crate_source(id.krate)
                .paths()
                .any(|p| p.starts_with(tcx.sess.opts.sysroot.path()))
        {
            let unit = format!("{:?}", tcx.stable_crate_id(id.krate));
            // Preserve each occurrence, even for A,B,A versus A,B,B
            // when both Cargo packages use the same Rust library name.
            self.push("@")?;
            self.units.push(unit);
        }
        self.push(category(tcx.def_kind(id)))?;
        self.push(" ")?;
        self.push(&self.names.named(id)?)
    }

    fn args(&mut self, args: impl Iterator<Item = ty::GenericArg<'tcx>>) -> Option<()> {
        let mut first = true;
        for arg in args {
            self.push(if first { "<" } else { "," })?;
            first = false;
            match arg.kind() {
                GenericArgKind::Lifetime(r) => self.push(&lifetime(r)?)?,
                GenericArgKind::Type(t) => self.ty(t)?,
                GenericArgKind::Const(c) => self.constant(c)?,
            }
        }
        if !first {
            self.push(">")?;
        }
        Some(())
    }

    fn constant(&mut self, c: ty::Const<'tcx>) -> Option<()> {
        match c.kind() {
            ty::ConstKind::Param(p) => self.push(&format!("N{}", p.index)),
            ty::ConstKind::Value(v) => {
                self.ty(v.ty)?;
                self.push(&format!(":{}", v.try_to_leaf()?.to_bits_unchecked()))
            }
            _ => None,
        }
    }

    fn tuple(&mut self, types: impl Iterator<Item = Ty<'tcx>>) -> Option<()> {
        self.push("(")?;
        for (i, t) in types.enumerate() {
            if i > 0 {
                self.push(",")?;
            }
            self.ty(t)?;
        }
        self.push(")")
    }

    fn ty(&mut self, t: Ty<'tcx>) -> Option<()> {
        self.remaining = self.remaining.checked_sub(1)?;
        match *t.kind() {
            ty::Bool => self.push("bool"),
            ty::Char => self.push("char"),
            ty::Int(i) => self.push(i.name_str()),
            ty::Uint(i) => self.push(i.name_str()),
            ty::Float(f) => self.push(f.name_str()),
            ty::Str => self.push("str"),
            ty::Never => self.push("!"),
            ty::Param(p) => self.push(&format!("T{}", p.index)),
            ty::Adt(def, args) => {
                self.nominal(def.did())?;
                self.args(args.iter())
            }
            ty::Tuple(types) => self.tuple(types.iter()),
            ty::Dynamic(bounds, region) if bounds.len() == 1 => {
                let principal = bounds.principal()?.no_bound_vars()?;
                self.push("(dyn ")?;
                self.nominal(principal.def_id)?;
                self.args(principal.args.iter())?;
                self.push(&format!(" + {})", lifetime(region)?))
            }
            ty::FnPtr(types, header)
                if header.abi().name() == "Rust"
                    && header.safety().is_safe()
                    && !header.c_variadic() =>
            {
                let signature = types.no_bound_vars()?;
                self.push("fn")?;
                self.tuple(signature.inputs().iter().copied())?;
                self.push("->")?;
                self.ty(signature.output())
            }
            ty::Slice(t) => {
                self.push("[")?;
                self.ty(t)?;
                self.push("]")
            }
            ty::Array(t, n) => {
                self.push("[")?;
                self.ty(t)?;
                self.push(";")?;
                self.constant(n)?;
                self.push("]")
            }
            ty::Ref(r, t, m) => {
                self.push(&format!("&{} {}", lifetime(r)?, m.prefix_str()))?;
                self.ty(t)
            }
            ty::RawPtr(t, m) => {
                self.push(m.ptr_str())?;
                self.ty(t)
            }
            _ => None,
        }
    }
}

fn anonymous(name: &str) -> bool {
    name.contains(['#', '{']) || name.split("::").any(|s| s == "_")
}

fn lifetime(r: ty::Region<'_>) -> Option<String> {
    match r.kind() {
        ty::ReStatic => Some("'static".into()),
        ty::ReEarlyParam(p) => Some(format!("'{}", p.index)),
        _ => None,
    }
}
