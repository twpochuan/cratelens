use crate::policy::Policy;
use serde_json::{Map, Value, json};

// Use validated IDs, including generated ones, before target-specific filtering.
pub(crate) fn capture(p: &Policy) -> Value {
    let doc: toml::Value = toml::from_str(&p.text).expect("policy has been validated");
    let doc = json!(doc);
    let mut rules = Map::new();
    let b = &p.boundaries;
    let mut collect = |kind: &str, ids: Vec<&String>| {
        for (id, rule) in ids
            .into_iter()
            .zip(doc["rules"][kind].as_array().into_iter().flatten())
        {
            rules.insert(id.clone(), json!({ "kind": kind, "settings": rule }));
        }
    };
    collect("forbid", p.forbid.iter().map(|r| &r.id).collect());
    collect(
        "unreferenced",
        p.unreferenced.iter().map(|r| &r.id).collect(),
    );
    collect("acyclic", b.acyclic.iter().map(|r| &r.id).collect());
    collect("layers", b.layers.iter().map(|r| &r.id).collect());
    collect("gateway", b.gateway.iter().map(|r| &r.id).collect());
    collect("construct", b.construct.iter().map(|r| &r.id).collect());
    collect(
        "public_api_forbid",
        b.public_api_forbid.iter().map(|r| &r.id).collect(),
    );
    for (krate, module) in doc["modules"].as_object().into_iter().flatten() {
        rules.insert(
            format!("modules.{krate}"),
            json!({"kind":"modules","settings":module}),
        );
    }
    for id in &p.ids {
        let manifest = &doc["manifest"];
        let settings = match id.as_str() {
            "manifest" => manifest.clone(),
            "manifest.strict_direct_deps" => json!({
                "strict_direct_deps": manifest["strict_direct_deps"],
                "packages": manifest["packages"]
            }),
            "limits.file_lines" => doc["limits"].clone(),
            // A project can choose a manifest-looking ID for an ordinary rule.
            _ if rules.contains_key(id) => continue,
            _ => id
                .strip_prefix("manifest.")
                .and_then(|field| manifest.get(field))
                .cloned()
                .unwrap_or(Value::Null),
        };
        rules.entry(id.clone()).or_insert(settings);
    }
    json!({"rules":rules,"waivers":p.waivers,"scenarios":doc.get("scenarios").cloned().unwrap_or(json!({})),
        "coverage":p.coverage.required_files})
}
