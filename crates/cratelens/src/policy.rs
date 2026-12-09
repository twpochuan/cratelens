use crate::judge::Rule;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    #[serde(default)]
    rules: Rules,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    #[serde(default)]
    forbid: Vec<Forbid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forbid {
    id: Option<String>,
    from: String,
    to: Vec<String>,
    #[serde(default)]
    reason: String,
}

fn valid_pattern(pattern: &str) -> bool {
    let prefix = pattern.strip_suffix("::**").unwrap_or(pattern);
    pattern == "**"
        || prefix.split("::").all(|segment| {
            !segment.is_empty() && segment.chars().all(|c| c.is_alphanumeric() || c == '_')
        })
}

pub(crate) fn load(path: &Path, required: bool) -> Result<Option<Vec<Rule>>, String> {
    let text = match fs::read_to_string(path) {
        Err(e) if e.kind() == ErrorKind::NotFound && !required => return Ok(None),
        other => other.map_err(|e| format!("read policy {}: {e}", path.display()))?,
    };
    let policy: PolicyFile =
        toml::from_str(&text).map_err(|e| format!("policy {}: {e}", path.display()))?;
    if policy.version != 1 {
        return Err(format!("unsupported policy version {}", policy.version));
    }
    let mut ids = BTreeSet::new();
    let mut rules = Vec::new();
    for forbid in policy.rules.forbid {
        if forbid.to.is_empty()
            || !valid_pattern(&forbid.from)
            || !forbid.to.iter().all(|p| valid_pattern(p))
        {
            return Err("forbid requires a source and at least one destination; use Rust paths, **, or a trailing ::**".into());
        }
        let mut targets = forbid.to;
        targets.sort();
        targets.dedup();
        let id = forbid
            .id
            .unwrap_or_else(|| format!("forbid({} -> {})", forbid.from, targets.join(",")));
        if id.trim().is_empty() || !ids.insert(id.clone()) {
            return Err(format!("empty or duplicate rule id: {id:?}"));
        }
        rules.push(Rule {
            id,
            from: forbid.from,
            to: targets,
            reason: forbid.reason,
        });
    }
    Ok(Some(rules))
}
