use serde::Deserialize;
use std::collections::BTreeMap;
use std::rc::Rc;

// Ordered Cargo identities distinguish receiver arguments within a scan.
// A package ID can contain an absolute path. Never put one into a report.
pub(crate) type ScanName = (String, Vec<Rc<str>>);

#[derive(Clone, Default, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Identity {
    #[default]
    Plain,
    Named(String),
    Linked(Box<(String, Vec<String>)>),
    Shadowed(String),
    Unproven,
}

impl Identity {
    // Resolve each nested type in order. The in-memory declaration key
    // uses exact packages. Portable grants use only verified target names.
    pub(crate) fn resolve(&self, owners: &BTreeMap<String, Rc<str>>) -> Option<ScanName> {
        let Self::Linked(link) = self else {
            return None;
        };
        if link.1.is_empty() || link.0.matches('@').count() != link.1.len() {
            return None;
        }
        let slots = link
            .1
            .iter()
            .map(|id| owners.get(id).cloned())
            .collect::<Option<_>>()?;
        Some((link.0.clone(), slots))
    }

    pub(crate) fn qualify(&mut self, owners: &BTreeMap<String, Rc<str>>) {
        if matches!(self, Self::Linked(_)) {
            let Some((mut name, slots)) = self.resolve(owners) else {
                *self = Self::Unproven;
                return;
            };
            for scope in slots {
                if name.len() + scope.len() + 3 > 4096 {
                    *self = Self::Unproven;
                    return;
                }
                name.push_str(&format!("@[{scope}]"));
            }
            *self = Self::Named(name);
        }
    }

    pub(crate) fn unproven(&self) -> bool {
        matches!(self, Self::Unproven | Self::Shadowed(_))
    }

    pub(crate) fn name<'a>(&'a self, raw: &'a str) -> &'a str {
        if let Self::Named(path) | Self::Shadowed(path) = self {
            path
        } else {
            raw
        }
    }
}
