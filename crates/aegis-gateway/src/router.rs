//! Role-based routing: `models.yaml` maps agent roles to provider/model
//! specs; keys come from env and never hit disk or logs.
//!
//! Spec formats:
//!   anthropic/<model>     → api.anthropic.com     (ANTHROPIC_API_KEY)
//!   openai/<model>        → api.openai.com        (OPENAI_API_KEY)
//!   openrouter/<model>    → openrouter.ai         (OPENROUTER_API_KEY)
//!   ollama/<model>        → localhost:11434       (no key)
//!   custom|<base>/<model> → any OpenAI-compatible (AEGIS_CUSTOM_API_KEY)
//!
//! AEGIS_BASE_<PROVIDER> overrides the endpoint (vLLM, LM Studio, proxies).

use crate::anthropic::AnthropicProvider;
use crate::openai::OpenAiProvider;
use crate::provider::{LlmProvider, ProviderError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleAssignment {
    #[serde(default)]
    pub role: String,
    /// e.g. "anthropic/claude-opus-4.5", "ollama/whiterabbitneo-70b"
    pub model: String,
    #[serde(default)]
    pub fallback: Vec<String>,
    /// USD per 1M input tokens (optional — enables real spend tracking).
    #[serde(default)]
    pub cost_in: Option<f64>,
    /// USD per 1M output tokens.
    #[serde(default)]
    pub cost_out: Option<f64>,
    /// Escalation spec: a stronger/slower model the router hands a task to
    /// when the primary one gets stuck (max_turns, no submit). Resolved
    /// only when requested — absent means no escalation for the role.
    #[serde(default)]
    pub escalate_to: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ModelRouter {
    pub assignments: BTreeMap<String, RoleAssignment>,
}

fn env_key(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// Parse a model spec into a provider instance.
pub fn build_provider(spec: &str) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    if let Some(rest) = spec.strip_prefix("custom|") {
        // base may contain "https://…" — split on the LAST '/'.
        let (base, model) = rest.rsplit_once('/').unwrap_or(("", ""));
        if base.is_empty() || model.is_empty() {
            return Err(ProviderError::NotConfigured(format!(
                "custom spec needs custom|<base_url>/<model>, got {spec}"
            )));
        }
        return Ok(Arc::new(OpenAiProvider::new(
            model,
            base,
            env_key("AEGIS_CUSTOM_API_KEY"),
        )));
    }

    let (provider, model) = spec.split_once('/').ok_or_else(|| {
        ProviderError::NotConfigured(format!("bad spec '{spec}' — want provider/model"))
    })?;

    let env_base = |name: &str| env_key(&format!("AEGIS_BASE_{name}"));

    match provider {
        "anthropic" => {
            let key = env_key("ANTHROPIC_API_KEY")
                .or_else(|| env_key("AEGIS_ANTHROPIC_API_KEY"))
                .ok_or(ProviderError::Auth)?;
            Ok(Arc::new(AnthropicProvider::new(model, key)))
        }
        "openai" => {
            let key = env_key("OPENAI_API_KEY")
                .or_else(|| env_key("AEGIS_OPENAI_API_KEY"))
                .ok_or(ProviderError::Auth)?;
            Ok(Arc::new(OpenAiProvider::new(
                model,
                env_base("OPENAI").unwrap_or_else(|| "https://api.openai.com/v1".into()),
                Some(key),
            )))
        }
        "openrouter" => {
            let key = env_key("OPENROUTER_API_KEY")
                .or_else(|| env_key("AEGIS_OPENROUTER_API_KEY"))
                .ok_or(ProviderError::Auth)?;
            Ok(Arc::new(OpenAiProvider::new(
                model,
                env_base("OPENROUTER")
                    .unwrap_or_else(|| "https://openrouter.ai/api/v1".into()),
                Some(key),
            )))
        }
        "ollama" => Ok(Arc::new(OpenAiProvider::new(
            model,
            env_base("OLLAMA").unwrap_or_else(|| "http://localhost:11434/v1".into()),
            env_key("OLLAMA_API_KEY"),
        ))),
        other => Err(ProviderError::NotConfigured(format!(
            "unknown provider '{other}' — supported: anthropic, openai, openrouter, ollama, custom|<base>/<model>"
        ))),
    }
}

impl ModelRouter {
    /// Load role assignments from a models.yaml (flat role: spec map or
    /// role: {model, fallback} form).
    pub fn from_yaml(text: &str) -> anyhow::Result<Self> {
        let raw: BTreeMap<String, serde_yaml::Value> = serde_yaml::from_str(text)?;
        let mut assignments = BTreeMap::new();
        for (role, v) in raw {
            let ra = match v {
                serde_yaml::Value::String(spec) => RoleAssignment {
                    role: role.clone(),
                    model: spec,
                    fallback: vec![],
                    cost_in: None,
                    cost_out: None,
                    escalate_to: None,
                },
                other => serde_yaml::from_value(other)?,
            };
            assignments.insert(role, ra);
        }
        Ok(Self { assignments })
    }

    /// (usd per 1M input, per 1M output) for a role, if configured.
    pub fn price_for(&self, role: &str) -> Option<(f64, f64)> {
        self.resolve(role)
            .and_then(|a| a.cost_in.zip(a.cost_out))
    }

    pub fn resolve(&self, role: &str) -> Option<&RoleAssignment> {
        self.assignments
            .get(role)
            .or_else(|| self.assignments.get("default"))
    }

    /// Instantiate the provider chain for a role (primary + fallbacks).
    pub fn provider_for(
        &self,
        role: &str,
    ) -> Result<Vec<Arc<dyn LlmProvider>>, ProviderError> {
        let ra = self
            .resolve(role)
            .ok_or_else(|| ProviderError::NotConfigured(role.into()))?;
        let mut chain = vec![build_provider(&ra.model)?];
        for f in &ra.fallback {
            if let Ok(p) = build_provider(f) {
                chain.push(p);
            }
        }
        Ok(chain)
    }

    /// The escalation provider for a role (`<role>:escalated` convention),
    /// or None when the role has no `escalate_to` configured or its spec
    /// fails to build (missing key etc. — absence is not an error).
    pub fn escalation_for(&self, role: &str) -> Option<Arc<dyn LlmProvider>> {
        let role = role.strip_suffix(":escalated").unwrap_or(role);
        let ra = self.resolve(role)?;
        let spec = ra.escalate_to.as_ref()?;
        build_provider(spec).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_absent_means_none() {
        let r = ModelRouter::from_yaml("solver:\n  model: ollama/qwen3\n").unwrap();
        assert!(r.escalation_for("solver").is_none());
        assert!(r.escalation_for("solver:escalated").is_none());
    }

    #[test]
    fn escalation_resolves_ollama_without_key() {
        let yaml = "solver:\n  model: ollama/qwen3\n  escalate_to: ollama/whiterabbitneo-70b\n";
        let r = ModelRouter::from_yaml(yaml).unwrap();
        // ollama needs no key, so the escalation provider builds.
        assert!(r.escalation_for("solver").is_some());
        assert!(r.escalation_for("solver:escalated").is_some());
        // Unknown roles yield nothing.
        assert!(r.escalation_for("nonexistent").is_none());
    }

    #[test]
    fn escalation_missing_key_yields_none_not_error() {
        let yaml = "solver:\n  model: ollama/qwen3\n  escalate_to: anthropic/claude-opus-4.5\n";
        let r = ModelRouter::from_yaml(yaml).unwrap();
        // No ANTHROPIC_API_KEY in the test env => absent, not fatal.
        if std::env::var("ANTHROPIC_API_KEY").is_err() {
            assert!(r.escalation_for("solver").is_none());
        }
    }
}
