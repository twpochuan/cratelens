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
    // Never grant debt by copying the draft. Keep approved counts active
    // and put proposed changes next to the specific allowance they affect.
    let current: Vec<Waiver> = table
        .remove("waivers")
        .map(|v| v.try_into())
        .transpose()
        .map_err(|e| format!("invalid existing waivers: {e}"))?
        .unwrap_or_default();
    let mut text =
        toml::to_string_pretty(&table).map_err(|e| format!("serialize draft policy: {e}"))?;
    let mut suggestions = BTreeMap::new();
    for w in &new_waivers {
        // A concrete allowance can be shared by several scenario names.
        suggestions
            .entry((&w.rule, &w.scenario, &w.key))
            .and_modify(|old: &mut &Waiver| {
                if old.count < w.count {
                    *old = w;
                }
            })
            .or_insert(w);
    }
    let mut increases = 0;
    for w in &current {
        text.push('\n');
        if let Some(proposed) = suggestions.remove(&(&w.rule, &w.scenario, &w.key))
            && proposed.count > w.count
        {
            increases += 1;
            text.push_str(&format!(
                "# Review before increasing this waiver from {} to {}. Edit its count if approved.\n",
                w.count, proposed.count
            ));
        }
        text.push_str(&entry(w)?);
    }
    let additions = suggestions.len();
    if additions > 0 {
        text.push_str(
            "\n# Proposed waivers are inactive. Review each one before uncommenting it.\n",
        );
        for proposed in suggestions.into_values() {
            text.push('\n');
            // TOML can serialize a single value across several lines.
            for line in entry(proposed)?.lines() {
                text.push_str(if line.is_empty() { "#" } else { "# " });
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    if additions + increases > 0 {
        eprintln!(
            "Review proposed waiver changes ({additions} new, {increases} increases). \
             The draft keeps only existing allowances active."
        );
    }
    Ok(text)
}

fn entry(waiver: &Waiver) -> Result<String, String> {
    toml::to_string_pretty(&BTreeMap::from([("waivers", [waiver])]))
        .map_err(|e| format!("serialize draft waiver: {e}"))
}
