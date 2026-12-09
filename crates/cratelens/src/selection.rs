use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Selection {
    pub profile: String,
    pub target: Option<String>,
    pub features: Vec<String>,
    pub all_features: bool,
    pub no_default_features: bool,
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            profile: "dev".into(),
            target: None,
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
        }
    }
}

impl Selection {
    pub(crate) fn normalize(&mut self) -> Result<(), String> {
        if self.profile.trim().is_empty()
            || self.target.as_ref().is_some_and(|v| v.trim().is_empty())
        {
            return Err("profile and target names must be nonempty".into());
        }
        if self
            .features
            .iter()
            .any(|v| v.is_empty() || v.contains(',') || v.chars().any(char::is_whitespace))
        {
            return Err("each selected feature must be a single nonempty Cargo feature".into());
        }
        if self.all_features && (self.no_default_features || !self.features.is_empty()) {
            return Err(
                "--all-features cannot be combined with --features or --no-default-features".into(),
            );
        }
        self.features.sort();
        self.features.dedup();
        Ok(())
    }
}
