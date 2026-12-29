//! Pure environment synthesis for launching an Anthropic-speaking agent CLI against any
//! supported provider.
//!
//! No environment variables are read or mutated by this module; [`build_provider_env`] returns a
//! declarative [`ProviderEnv`] describing which variables to set and which inherited variables to
//! strip before spawning the child process.
//!
//! | Provider | `ANTHROPIC_BASE_URL` | Credentials |
//! | --- | --- | --- |
//! | `claude` | — | CLI's own login (`CLAUDE_CODE_OAUTH_TOKEN` preserved) |
//! | `anthropic` | — | `ANTHROPIC_API_KEY` |
//! | `deepseek` | `<base>/anthropic` | `ANTHROPIC_AUTH_TOKEN` |
//! | `openrouter` | `<base>` | `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY=""` |
//! | `ollama` | `<base>` | `ANTHROPIC_AUTH_TOKEN` = [`OLLAMA_TOKEN`] |
//! | `anthropic-compatible` | `<base>` | `ANTHROPIC_AUTH_TOKEN` |
//! | `openai`, `openai-compatible` | loopback bridge URL | `ANTHROPIC_AUTH_TOKEN` = per-launch [`BridgeToken`], `ANTHROPIC_API_KEY=""` |
//!
//! Bridged providers never place their upstream API key in the synthesized environment.

use std::collections::BTreeMap;
use std::fmt;

use crate::config::{BridgeToken, ProviderKind, ValidatedProviderConfig};

/// Placeholder auth token supplied to local Ollama endpoints.
pub const OLLAMA_TOKEN: &str = "ollama";

/// Environment variable name carrying the CLI bearer auth token.
pub const AUTH_TOKEN_VAR: &str = "ANTHROPIC_AUTH_TOKEN";

/// Environment variable name carrying the Anthropic API key.
pub const API_KEY_VAR: &str = "ANTHROPIC_API_KEY";

/// Environment variable name carrying the base URL override.
pub const BASE_URL_VAR: &str = "ANTHROPIC_BASE_URL";

/// Environment variable name carrying the Claude CLI config directory override.
pub const CLAUDE_CONFIG_DIR_VAR: &str = "CLAUDE_CONFIG_DIR";

/// Prefix stripped from the child environment before applying provider variables.
pub const ANTHROPIC_PREFIX: &str = "ANTHROPIC_";

/// Cloud-provider switches and sub-agent model override stripped from the child environment.
pub const ELSEWHERE_VARS: [&str; 4] = [
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_SUBAGENT_MODEL",
];

/// Environment variable carrying a Claude CLI OAuth login token (kept only for `claude`).
pub const LOGIN_TOKEN_VAR: &str = "CLAUDE_CODE_OAUTH_TOKEN";

/// Model override variables and whether each receives the fast model (`true`) or primary model.
pub const MODEL_VARS: [(&str, bool); 7] = [
    ("ANTHROPIC_MODEL", false),
    ("ANTHROPIC_DEFAULT_FABLE_MODEL", false),
    ("ANTHROPIC_DEFAULT_OPUS_MODEL", false),
    ("ANTHROPIC_DEFAULT_SONNET_MODEL", false),
    ("CLAUDE_CODE_SUBAGENT_MODEL", false),
    ("ANTHROPIC_DEFAULT_HAIKU_MODEL", true),
    ("ANTHROPIC_SMALL_FAST_MODEL", true),
];

/// Loopback bridge address and per-launch token passed to [`build_provider_env`] for bridged
/// providers (`openai` and `openai-compatible`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeEndpoint {
    /// Loopback HTTP base URL serving Anthropic Messages (for example `http://127.0.0.1:47000`).
    pub base_url: String,
    /// Ephemeral launch token; `Debug` is redacted.
    pub token: BridgeToken,
}

impl BridgeEndpoint {
    /// Creates a bridge endpoint descriptor, trimming any trailing slash on `base_url`.
    pub fn new(base_url: impl AsRef<str>, token: BridgeToken) -> Self {
        Self {
            base_url: base_url.as_ref().trim().trim_end_matches('/').to_owned(),
            token,
        }
    }
}

/// Declarative environment patch for launching the agent CLI.
///
/// `Debug` prints variable **names** only, never their values, so logging a `ProviderEnv` cannot
/// leak API keys or bridge tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderEnv {
    set: BTreeMap<String, String>,
    remove: Vec<String>,
    remove_prefixed: Vec<String>,
    models_overridden: bool,
    elsewhere: bool,
    bridged: bool,
    program_override: Option<String>,
    config_dir: Option<String>,
}

impl fmt::Debug for ProviderEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.set.keys().map(String::as_str).collect();
        f.debug_struct("ProviderEnv")
            .field("set", &names)
            .field("remove", &self.remove)
            .field("remove_prefixed", &self.remove_prefixed)
            .field("models_overridden", &self.models_overridden)
            .field("elsewhere", &self.elsewhere)
            .field("bridged", &self.bridged)
            .field("program_override", &self.program_override)
            .field("config_dir", &self.config_dir)
            .finish()
    }
}

impl ProviderEnv {
    /// Variables to set on the child process.
    pub fn set_vars(&self) -> &BTreeMap<String, String> {
        &self.set
    }

    /// Exact variable names to remove from the inherited environment.
    pub fn remove_vars(&self) -> &[String] {
        &self.remove
    }

    /// Variable name prefixes to remove from the inherited environment.
    pub fn remove_prefixed(&self) -> &[String] {
        &self.remove_prefixed
    }

    /// Looks up a variable that will be set.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.set.get(name).map(String::as_str)
    }

    /// Returns `true` if `name` would be stripped by either an exact removal or a prefix rule.
    pub fn strips(&self, name: &str) -> bool {
        self.remove.iter().any(|item| item == name)
            || self
                .remove_prefixed
                .iter()
                .any(|prefix| name.starts_with(prefix))
    }

    /// Whether explicit or default models are mapped (callers should drop any `--model=` flag).
    pub fn models_overridden(&self) -> bool {
        self.models_overridden
    }

    /// Whether the child points at a non-Anthropic endpoint.
    pub fn elsewhere(&self) -> bool {
        self.elsewhere
    }

    /// Whether the child reaches the upstream provider through the loopback `OpenAI` bridge.
    pub fn bridged(&self) -> bool {
        self.bridged
    }

    /// Optional binary path override (only set for [`ProviderKind::Claude`]).
    pub fn program_override(&self) -> Option<&str> {
        self.program_override.as_deref()
    }

    /// Optional `CLAUDE_CONFIG_DIR` override (only set for [`ProviderKind::Claude`]).
    pub fn config_dir(&self) -> Option<&str> {
        self.config_dir.as_deref()
    }
}

/// Synthesizes the environment patch for `config`, optionally routing bridged providers through
/// `bridge`.
///
/// Returns `None` when a required key is missing, when a bridged provider lacks either a model
/// name or a [`BridgeEndpoint`], or when a non-Anthropic direct provider has no base URL.
pub fn build_provider_env(
    config: &ValidatedProviderConfig,
    bridge: Option<&BridgeEndpoint>,
) -> Option<ProviderEnv> {
    let provider = config.provider;
    let base = config.effective_base_url();
    let key = || config.api_key.as_ref().map(|k| k.as_str().to_owned());

    let mut set = BTreeMap::new();
    let mut bridged = false;

    match provider {
        ProviderKind::Claude => {}
        ProviderKind::Anthropic => {
            set.insert(API_KEY_VAR.to_owned(), key()?);
        }
        ProviderKind::DeepSeek => {
            set.insert(BASE_URL_VAR.to_owned(), format!("{}/anthropic", base?));
            set.insert(AUTH_TOKEN_VAR.to_owned(), key()?);
        }
        ProviderKind::OpenRouter => {
            set.insert(BASE_URL_VAR.to_owned(), base?.to_owned());
            set.insert(AUTH_TOKEN_VAR.to_owned(), key()?);
            // Explicitly blank so an inherited Anthropic key is never tried alongside.
            set.insert(API_KEY_VAR.to_owned(), String::new());
        }
        ProviderKind::Ollama => {
            set.insert(BASE_URL_VAR.to_owned(), base?.to_owned());
            set.insert(AUTH_TOKEN_VAR.to_owned(), OLLAMA_TOKEN.to_owned());
        }
        ProviderKind::CustomAnthropic => {
            set.insert(BASE_URL_VAR.to_owned(), base?.to_owned());
            set.insert(AUTH_TOKEN_VAR.to_owned(), key()?);
        }
        ProviderKind::OpenAi | ProviderKind::CustomOpenAi => {
            if provider == ProviderKind::OpenAi {
                config.api_key.as_ref()?;
            }
            config.model.as_ref()?;
            let bridge = bridge?;
            set.insert(BASE_URL_VAR.to_owned(), bridge.base_url.clone());
            set.insert(AUTH_TOKEN_VAR.to_owned(), bridge.token.as_str().to_owned());
            set.insert(API_KEY_VAR.to_owned(), String::new());
            bridged = true;
        }
    }

    let (default_model, default_fast) = provider.default_models();
    let model = config.model.as_deref().or(default_model);
    let fast = config.fast_model.as_deref().or(default_fast).or(model);
    if let (Some(model), Some(fast)) = (model, fast) {
        for (name, is_fast) in MODEL_VARS {
            set.insert(
                name.to_owned(),
                if is_fast { fast } else { model }.to_owned(),
            );
        }
    }

    let mut remove: Vec<String> = ELSEWHERE_VARS.iter().map(|s| (*s).to_owned()).collect();
    if provider != ProviderKind::Claude {
        remove.push(LOGIN_TOKEN_VAR.to_owned());
    }

    let program_override = if provider == ProviderKind::Claude {
        config.binary_path.clone()
    } else {
        None
    };
    let config_dir = if provider == ProviderKind::Claude {
        config.config_dir.clone()
    } else {
        None
    };
    if let Some(dir) = &config_dir {
        set.insert(CLAUDE_CONFIG_DIR_VAR.to_owned(), dir.clone());
    }

    Some(ProviderEnv {
        set,
        remove,
        remove_prefixed: vec![ANTHROPIC_PREFIX.to_owned()],
        models_overridden: model.is_some(),
        elsewhere: bridged || (base.is_some() && provider != ProviderKind::Anthropic),
        bridged,
        program_override,
        config_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ApiKey;

    fn cfg(
        provider: ProviderKind,
        key: Option<&str>,
        model: Option<&str>,
    ) -> ValidatedProviderConfig {
        ValidatedProviderConfig {
            provider,
            api_key: key.map(|k| ApiKey::new(k).unwrap()),
            base_url: None,
            model: model.map(str::to_owned),
            fast_model: None,
            binary_path: None,
            config_dir: None,
        }
    }

    #[test]
    fn deepseek_uses_anthropic_subpath_and_default_models() {
        let env = build_provider_env(
            &cfg(ProviderKind::DeepSeek, Some("sk-ds-12345"), None),
            None,
        )
        .unwrap();
        assert_eq!(
            env.get(BASE_URL_VAR),
            Some("https://api.deepseek.com/anthropic")
        );
        assert_eq!(env.get(AUTH_TOKEN_VAR), Some("sk-ds-12345"));
        assert_eq!(env.get("ANTHROPIC_MODEL"), Some("deepseek-v4-pro"));
        assert_eq!(
            env.get("ANTHROPIC_DEFAULT_OPUS_MODEL"),
            Some("deepseek-v4-pro")
        );
        assert_eq!(
            env.get("ANTHROPIC_DEFAULT_HAIKU_MODEL"),
            Some("deepseek-v4-flash")
        );
        assert_eq!(
            env.get("ANTHROPIC_SMALL_FAST_MODEL"),
            Some("deepseek-v4-flash")
        );
        assert!(env.models_overridden());
        assert!(env.elsewhere());
        assert!(!env.bridged());
        assert!(env.strips("ANTHROPIC_CUSTOM_HEADERS"));
        assert!(env.strips("CLAUDE_CODE_USE_BEDROCK"));
        assert!(env.strips(LOGIN_TOKEN_VAR));
        assert!(!format!("{env:?}").contains("sk-ds-12345"));
    }

    #[test]
    fn anthropic_and_claude_preserve_expected_auth_boundaries() {
        let anthropic = build_provider_env(
            &cfg(ProviderKind::Anthropic, Some("sk-ant-123456"), None),
            None,
        )
        .unwrap();
        assert_eq!(anthropic.get(API_KEY_VAR), Some("sk-ant-123456"));
        assert_eq!(anthropic.get(BASE_URL_VAR), None);
        assert!(!anthropic.models_overridden());
        assert!(!anthropic.elsewhere());

        let mut claude_cfg = cfg(ProviderKind::Claude, None, Some("claude-sonnet-5-5"));
        claude_cfg.binary_path = Some("/opt/claude/bin/claude".to_owned());
        claude_cfg.config_dir = Some("/opt/claude/cfg".to_owned());
        let claude = build_provider_env(&claude_cfg, None).unwrap();
        assert_eq!(claude.get("ANTHROPIC_MODEL"), Some("claude-sonnet-5-5"));
        assert_eq!(claude.program_override(), Some("/opt/claude/bin/claude"));
        assert_eq!(claude.get(CLAUDE_CONFIG_DIR_VAR), Some("/opt/claude/cfg"));
        assert!(claude.models_overridden());
        assert!(claude.strips(API_KEY_VAR));
        assert!(!claude.strips(LOGIN_TOKEN_VAR));
    }

    #[test]
    fn openrouter_ollama_and_custom_anthropic_synthesize_base_and_token() {
        let mut router = cfg(
            ProviderKind::OpenRouter,
            Some("sk-or-12345"),
            Some("z-ai/glm-5"),
        );
        router.fast_model = Some("z-ai/glm-5-air".to_owned());
        let env = build_provider_env(&router, None).unwrap();
        assert_eq!(env.get(BASE_URL_VAR), Some("https://openrouter.ai/api"));
        assert_eq!(env.get(AUTH_TOKEN_VAR), Some("sk-or-12345"));
        assert_eq!(env.get(API_KEY_VAR), Some(""));
        assert_eq!(
            env.get("ANTHROPIC_DEFAULT_SONNET_MODEL"),
            Some("z-ai/glm-5")
        );
        assert_eq!(
            env.get("ANTHROPIC_DEFAULT_HAIKU_MODEL"),
            Some("z-ai/glm-5-air")
        );

        let mut ollama = cfg(ProviderKind::Ollama, None, Some("qwen3-coder"));
        ollama.base_url = Some("http://127.0.0.1:11434".to_owned());
        let env = build_provider_env(&ollama, None).unwrap();
        assert_eq!(env.get(BASE_URL_VAR), Some("http://127.0.0.1:11434"));
        assert_eq!(env.get(AUTH_TOKEN_VAR), Some(OLLAMA_TOKEN));
        assert_eq!(env.get("ANTHROPIC_SMALL_FAST_MODEL"), Some("qwen3-coder"));

        let mut custom = cfg(
            ProviderKind::CustomAnthropic,
            Some("tok-12345"),
            Some("m-1"),
        );
        custom.base_url = Some("https://gateway.example".to_owned());
        let env = build_provider_env(&custom, None).unwrap();
        assert_eq!(env.get(BASE_URL_VAR), Some("https://gateway.example"));
        assert_eq!(env.get(AUTH_TOKEN_VAR), Some("tok-12345"));
    }

    #[test]
    fn bridged_providers_never_expose_upstream_key() {
        let bridge = BridgeEndpoint::new(
            "http://127.0.0.1:47000/",
            BridgeToken::new("launch-tok-12345").unwrap(),
        );
        let mut openai = cfg(
            ProviderKind::OpenAi,
            Some("sk-proj-upstream-secret"),
            Some("gpt-big"),
        );
        openai.fast_model = Some("gpt-small".to_owned());
        let env = build_provider_env(&openai, Some(&bridge)).unwrap();
        assert!(env.bridged() && env.elsewhere());
        assert_eq!(env.get(BASE_URL_VAR), Some("http://127.0.0.1:47000"));
        assert_eq!(env.get(AUTH_TOKEN_VAR), Some("launch-tok-12345"));
        assert_eq!(env.get(API_KEY_VAR), Some(""));
        assert_eq!(env.get("ANTHROPIC_MODEL"), Some("gpt-big"));
        assert_eq!(env.get("ANTHROPIC_SMALL_FAST_MODEL"), Some("gpt-small"));
        for value in env.set_vars().values() {
            assert!(!value.contains("sk-proj-upstream-secret"));
        }
        assert!(!format!("{env:?}").contains("launch-tok-12345"));

        // Keyless OpenAI-compatible works when bridge and model are present.
        let local = cfg(ProviderKind::CustomOpenAi, None, Some("qwen"));
        let env = build_provider_env(&local, Some(&bridge)).unwrap();
        assert_eq!(env.get(AUTH_TOKEN_VAR), Some("launch-tok-12345"));
    }

    #[test]
    fn incomplete_configs_return_none() {
        let bridge = BridgeEndpoint::new(
            "http://127.0.0.1:47000",
            BridgeToken::new("launch-tok-12345").unwrap(),
        );
        assert!(
            build_provider_env(
                &cfg(ProviderKind::OpenAi, Some("sk-123456"), Some("m")),
                None
            )
            .is_none()
        );
        assert!(
            build_provider_env(&cfg(ProviderKind::OpenAi, None, Some("m")), Some(&bridge))
                .is_none()
        );
        assert!(
            build_provider_env(&cfg(ProviderKind::CustomOpenAi, None, None), Some(&bridge))
                .is_none()
        );
        assert!(build_provider_env(&cfg(ProviderKind::Anthropic, None, None), None).is_none());
        assert!(build_provider_env(&cfg(ProviderKind::DeepSeek, None, None), None).is_none());
    }
}
