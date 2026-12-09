use crate::{
    check::Selection,
    policy_checks::{ManifestPolicy, workspace_inventory},
    waivers::Waiver,
};
use std::path::Path;

// The caller supplies new waivers only after qualifying its observation.
// Preserve allowances for scenarios outside that observation.
pub(crate) fn draft(
    root: &Path,
    selection: &Selection,
    host: &str,
    existing_policy: Option<&str>,
    waivers: &[Waiver],
) -> Result<String, String> {
    let mut table: toml::Table = match existing_policy {
        Some(text) => toml::from_str(text).map_err(|e| format!("invalid existing policy: {e}"))?,
        None => {
            let manifest = ManifestPolicy {
                strict_direct_deps: true,
                packages: workspace_inventory(root, selection, host)?,
                ..Default::default()
            };
            let mut file = toml::Table::new();
            file.insert("version".into(), 1.into());
            file.insert(
                "manifest".into(),
                toml::Value::try_from(manifest).map_err(|e| e.to_string())?,
            );
            file
        }
    };
    if !waivers.is_empty() {
        let mut current: Vec<Waiver> = table
            .remove("waivers")
            .map(|v| v.try_into())
            .transpose()
            .map_err(|e| format!("invalid existing waivers: {e}"))?
            .unwrap_or_default();
        for w in waivers {
            if let Some(old) = current
                .iter_mut()
                .find(|x| x.rule == w.rule && x.scenario == w.scenario && x.key == w.key)
            {
                old.count = old.count.max(w.count);
            } else {
                current.push(w.clone());
            }
        }
        current.sort_by(|a, b| (&a.rule, &a.scenario, &a.key).cmp(&(&b.rule, &b.scenario, &b.key)));
        table.insert(
            "waivers".into(),
            toml::Value::try_from(current).map_err(|e| e.to_string())?,
        );
    }
    toml::to_string_pretty(&table).map_err(|e| format!("serialize draft policy: {e}"))
}
