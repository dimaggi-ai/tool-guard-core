use std::collections::BTreeMap;
use std::path::PathBuf;

/// Policy representation shared by the compiler and the YAML loader.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub schema_version: i64,
    pub lists: BTreeMap<String, Vec<String>>,
    pub patterns: BTreeMap<String, String>,
    pub tests: Vec<PolicyTest>,
    /// Used for diagnostics only. Never written into rules or hashes.
    pub source_path: String,
    pub source_lines: std::sync::Arc<std::collections::HashMap<String, usize>>,
    pub policy_id: String,
    pub org_id: String,
    pub name: String,
    pub description: String,
    pub version: i64,
    pub priority: i64,
    pub status: PolicyStatus,
    pub mode: PolicyMode,
    pub scope: PolicyScope,
    pub source_documents: Vec<SourceDocument>,
    pub rules: Vec<Rule>,
    /// Distinguishes omitted/null `rules` from an explicit empty `rules: []` for
    /// byte-exact Go json.Marshal compatibility in PolicySetHash.
    pub rules_explicit: bool,
    pub compliance: BTreeMap<String, Vec<String>>,
    pub created_by: String,
    pub approved_by: String,
    /// RFC3339Nano UTC string, or empty for zero Go time.Time ("0001-01-01T00:00:00Z").
    pub created_at: String,
    pub updated_at: String,
    pub approved_at: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PolicyStatus {
    Draft,
    Review,
    #[default]
    Approved,
    Archived,
}

impl PolicyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Review => "review",
            Self::Approved => "approved",
            Self::Archived => "archived",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "draft" => Some(Self::Draft),
            "review" => Some(Self::Review),
            "approved" => Some(Self::Approved),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PolicyMode {
    Shadow,
    #[default]
    Enforcement,
}

impl PolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Enforcement => "enforcement",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "shadow" => Some(Self::Shadow),
            "enforcement" => Some(Self::Enforcement),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Flag,
    Escalate,
    Deny,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Flag => "flag",
            Self::Escalate => "escalate",
            Self::Deny => "deny",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(Self::Allow),
            "flag" => Some(Self::Flag),
            "escalate" => Some(Self::Escalate),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }

    pub fn code(self) -> u32 {
        match self {
            Self::Allow => 1,
            Self::Flag => 2,
            Self::Escalate => 3,
            Self::Deny => 4,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyScope {
    pub org_ids: Vec<String>,
    pub agent_ids: Vec<String>,
    pub tool_names: Vec<String>,
    pub tool_groups: Vec<String>,
    pub intentionally_global: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceDocument {
    pub document_id: String,
    pub title: String,
    pub version: String,
    pub path: String,
    pub content_hash: String,
    pub uploaded_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Rule {
    pub rule_id: String,
    pub name: String,
    pub description: String,
    pub rule_type: String,
    pub enabled: Option<bool>,
    pub conditions: Condition,
    pub effect: String,
    pub effect_config: EffectConfig,
    pub citation: Citation,
    pub priority: i64,
}

impl Condition {
    pub(crate) fn nodes(&self) -> impl Iterator<Item = &Condition> {
        let mut stack = vec![self];
        std::iter::from_fn(move || {
            let node = stack.pop()?;
            stack.extend(
                node.and
                    .iter()
                    .chain(&node.or)
                    .chain(node.not.as_deref())
                    .rev(),
            );
            Some(node)
        })
    }

    pub(crate) fn at(&self, key: &str, e: crate::Error) -> crate::Error {
        e.key(format!("{}.{key}", self.source_key))
    }

    pub(crate) fn referenced_fields(&self) -> Vec<(&'static str, &str)> {
        let mut out = Vec::new();
        if !self.field.is_empty() {
            out.push(("field", self.field.as_str()));
        }
        if let ("gt_field" | "lt_field", Some(Value::String(s))) =
            (self.operator.as_str(), self.value.as_ref())
        {
            out.push(("value", s.as_str()));
        }
        if let Some(ref p) = self.plugin {
            out.extend(p.fields.iter().map(|s| ("plugin.fields", s.as_str())));
        }
        if let Some(ref p) = self.llm_classify {
            out.push(("llm_classify.prompt_field", p.prompt_field.as_str()));
            out.push(("llm_classify.image_url_field", p.image_url_field.as_str()));
        }
        if let Some(ref p) = self.write_classify {
            out.push(("write_classify.path_field", p.path_field.as_str()));
            out.push(("write_classify.content_field", p.content_field.as_str()));
        }
        if let Some(ref p) = self.path_classify {
            out.push(("path_classify.field", p.field.as_str()));
        }
        if let Some(ref p) = self.shell_classify {
            out.push(("shell_classify.field", p.field.as_str()));
        }
        if let Some(ref p) = self.http_classify {
            out.push(("http_classify.url_field", p.url_field.as_str()));
            out.push(("http_classify.method_field", p.method_field.as_str()));
        }
        out
    }
}

impl Rule {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectConfig {
    pub severity: String,
    pub escalate_to: String,
    pub timeout_minutes: i64,
    pub suggested_response: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Citation {
    pub document_id: String,
    pub document_title: String,
    pub section: String,
    pub page: i64,
    pub line: i64,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Condition {
    /// YAML location for diagnostics only.
    pub source_key: String,
    pub and: Vec<Condition>,
    pub or: Vec<Condition>,
    pub not: Option<Box<Condition>>,

    pub field: String,
    pub operator: String,
    pub value: Option<Value>,
    /// Internal-only JSON type mask check (`TG_L_TYPE`), used by `system_policies`
    /// for checks that have no YAML syntax (such as unknown shell target = `TG_T_NULL`).
    #[doc(hidden)]
    pub type_mask: Option<u32>,
    /// Internal-only parts of the folders of `inside` that stay open.
    #[doc(hidden)]
    pub open: Vec<String>,

    /// Dialect from a removed 0.8.1 `sql_classify` block, kept only for the refusal message.
    pub sql_classify: Option<String>,
    pub path_classify: Option<PathClassify>,
    pub shell_classify: Option<ShellClassify>,
    pub plugin: Option<Plugin>,
    pub llm_classify: Option<LlmClassify>,
    pub write_classify: Option<WriteClassify>,
    pub http_classify: Option<HttpClassify>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathClassify {
    pub field: String,
    pub require: PathRequire,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathRequire {
    pub clean_first: bool,
    pub absolute_only: bool,
    pub resolve_symlinks: bool,
    pub deny_on_resolve_failure: bool,
    pub denied_canonical_prefixes: Vec<String>,
    pub allowed_canonical_prefixes: Vec<String>,
    pub deny_shell_metas: bool,
    pub include_backslash: bool,
    pub max_path_length: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellClassify {
    pub field: String,
    pub require: ShellRequire,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellRequire {
    pub argv0_allowlist: Vec<String>,
    pub argv_deny_patterns: Vec<String>,
    pub max_argc: i64,
    pub denied_argv_paths: Vec<String>,
    pub resolve_symlinks: bool,
    pub argv_env_pattern_deny: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LlmClassify {
    pub prompt_field: String,
    pub image_url_field: String,
    pub forbidden: Vec<String>,
    pub backend: String,
    pub model: String,
    pub ollama_url: String,
    pub timeout_seconds: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteClassify {
    pub path_field: String,
    pub content_field: String,
    pub require: WriteRequire,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteRequire {
    pub allowed_path_prefixes: Vec<String>,
    pub denied_path_prefixes: Vec<String>,
    pub resolve_symlinks: bool,
    pub max_bytes: i64,
    pub denied_content_regex: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpClassify {
    pub url_field: String,
    pub method_field: String,
    pub require: HttpRequire,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpRequire {
    pub allowed_hosts: Vec<String>,
    pub denied_hosts: Vec<String>,
    pub allowed_schemes: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub denied_methods: Vec<String>,
    pub allowed_ports: Vec<i64>,
    pub denied_ports: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub policy_id: String,
    pub rule_id: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnAllow {
    Pass,
    Approve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnAsk {
    Deny,
    Ask,
}

#[derive(Debug, Clone)]
pub struct PluginConfig {
    pub name: String,
    pub path: String,
    pub sha256: String,
    /// More environment variables that the program may see, for example the name of a key.
    pub env: Vec<String>,
    pub time_ms: u32,
    pub max_output: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protection {
    pub paths: Vec<String>,
    /// A folder that is protected except for its parts in `open` (`*` is any one name).
    pub folder: String,
    pub open: Vec<String>,
    pub unknown_tools: bool,
    pub own_commands: bool,
    pub compat: bool,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub engine_version: String,
    pub log_path: String,
    pub log_required: bool,
    pub windows_paths: bool,
    /// Blocked and protected folders match in every letter case, as macOS finds them.
    pub fold_paths: bool,
    pub caller_mode: PolicyMode,
    pub on_unreadable: Effect,
    pub time_ms: u32,
    pub agent_id: String,
    /// Per-agent-program agent_id overrides (falls back to `agent_id`).
    pub agent_ids: BTreeMap<String, String>,
    pub on_allow: OnAllow,
    pub on_ask: OnAsk,
    /// Home directory for expanding `~/` in policy paths (`""` = none).
    pub home: String,
    /// Home directory for expanding `~`, `$HOME`, and bare `cd` in shell commands (`""` = unknown).
    pub shell_home: String,
    /// Watch-only mode (`mode: watch`): log everything and never stop a call.
    pub watch: bool,
    pub plugins: Vec<PluginConfig>,
    /// Where `llm-classify` lies when `plugins` does not name it (empty = nowhere).
    pub program_dir: PathBuf,
    /// Accept the place that an allowed folder of `outside` leads to. Off when the rules are
    /// prepared for one call, because an agent could make the folder a link between two calls.
    pub follow_allowed: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            engine_version: "0.9.0".to_string(),
            log_path: String::new(),
            log_required: false,
            windows_paths: false,
            fold_paths: false,
            caller_mode: PolicyMode::Enforcement,
            on_unreadable: Effect::Deny,
            time_ms: 0,
            agent_id: "coding-agent".to_string(),
            agent_ids: BTreeMap::new(),
            on_allow: OnAllow::Pass,
            on_ask: OnAsk::Deny,
            home: String::new(),
            shell_home: String::new(),
            watch: false,
            plugins: Vec::new(),
            program_dir: PathBuf::new(),
            follow_allowed: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
    pub name: String,
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent: String,
    pub call: serde_json::Value,
    pub expect: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule: String,
}
