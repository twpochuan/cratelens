use crate::{
    boundaries::BoundaryPolicy,
    judge::Reference,
    policy_checks::workspace_inventory,
    selection::Selection,
    waivers::{self, Waiver},
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const STARTER: &str = r#"
version = 1

[[rules.acyclic]]
id = "module-cycles"
scope = "module"
reason = "Keep modules independently reusable."
"#;

pub(crate) struct Observation<'a> {
    pub refs: &'a [Reference],
    pub scenario: &'a str,
    pub waivers: &'a [Waiver],
}

fn starter(observation: &Observation<'_>) -> Result<(toml::Table, Vec<Waiver>), String> {
    let mut table: toml::Table = toml::from_str(STARTER).map_err(|e| e.to_string())?;
    let rules = BoundaryPolicy {
        acyclic: table["rules"]["acyclic"]
            .clone()
            .try_into()
            .map_err(|e: toml::de::Error| e.to_string())?,
        ..Default::default()
    };
    let observed = rules.evaluate(observation.refs);
    let allowances = waivers::draft(&observed.findings, observation.scenario);
    let mut names = BTreeMap::<&str, BTreeSet<&str>>::new();
    for item in observation.refs.iter().filter(|r| r.kind == "module") {
        let (krate, module) = item.target.split_once("::").unwrap_or((&item.target, ""));
        names.entry(krate).or_default().insert(module);
    }
    // Start with one owner per crate and list its observed modules explicitly.
    // A maintainer can split owners without first guessing a project's intended layering.
    let mut modules = toml::Table::new();
    for (krate, observed) in names {
        let mut owner = toml::Table::new();
        owner.insert(
            "allow_internal".into(),
            toml::Value::try_from(BTreeMap::from([("", Vec::<String>::new())]))
                .map_err(|e| e.to_string())?,
        );
        owner.insert(
            "owners".into(),
            toml::Value::try_from(BTreeMap::from([("", observed)])).map_err(|e| e.to_string())?,
        );
        modules.insert(krate.to_owned(), toml::Value::Table(owner));
    }
    table.insert("modules".into(), toml::Value::Table(modules));
    Ok((table, allowances))
}

pub(crate) fn draft(
    root: &Path,
    selection: &Selection,
    host: &str,
    existing_policy: Option<&str>,
    observation: Observation<'_>,
    strict_deps: bool,
) -> Result<String, String> {
    let (mut table, new_waivers) = match existing_policy {
        Some(text) => (
            toml::from_str(text).map_err(|e| format!("invalid existing policy: {e}"))?,
            observation.waivers.to_vec(),
        ),
        None => starter(&observation)?,
    };
    if strict_deps {
        let manifest = table
            .entry("manifest")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        let manifest = manifest.as_table_mut().ok_or("manifest must be a table")?;
        if manifest
            .get("strict_direct_deps")
            .and_then(toml::Value::as_bool)
            != Some(true)
        {
            manifest.insert(
                "packages".into(),
                toml::Value::try_from(workspace_inventory(root, selection, host)?)
                    .map_err(|e| e.to_string())?,
            );
            manifest.insert("strict_direct_deps".into(), true.into());
        }
    }
    if !new_waivers.is_empty() {
        let mut current: Vec<Waiver> = table
            .remove("waivers")
            .map(|v| v.try_into())
            .transpose()
            .map_err(|e| format!("invalid existing waivers: {e}"))?
            .unwrap_or_default();
        for w in new_waivers {
            if let Some(old) = current
                .iter_mut()
                .find(|x| x.rule == w.rule && x.scenario == w.scenario && x.key == w.key)
            {
                old.count = old.count.max(w.count);
            } else {
                current.push(w);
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
