//! CLI flag parsing and startup validation for `tg-proxy`.
//! Preserves Go `flag` syntax (`-flag`, `--flag`, `-flag=value`, `-flag value`)
//! and 0.8.1 defaults, while refusing removed `-tools-yaml`.

use std::fs;
use std::path::{absolute, Path, PathBuf};

use tg_policy::{
    program_dir, system_policies as build_system_policies, PluginConfig, Policy, PolicyMode,
    Protection,
};

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSyncMode {
    Every,
    Interval,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyField {
    Agent,
    Session,
    Org,
}

impl KeyField {
    pub fn value(self, facts: &tg_engine::Facts) -> &str {
        match self {
            Self::Agent => &facts.agent,
            Self::Session => &facts.session,
            Self::Org => &facts.org,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyField::Agent => "agent_id",
            KeyField::Session => "session_id",
            KeyField::Org => "org_id",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub policy_dir: PathBuf,
    pub audit_log: PathBuf,
    pub default_mode: PolicyMode,
    pub fail_closed: bool,
    pub unknown_tools_deny: bool,
    pub max_envelope_depth: usize,
    pub audit_sync_mode: AuditSyncMode,
    pub audit_sync_every: u64,
    pub audit_rotate_bytes: u64,
    pub rate_limit_rps: f64,
    pub rate_limit_burst: f64,
    pub rate_limit_key_by: KeyField,
    pub velocity_track: bool,
    pub velocity_key_by: KeyField,
    pub approver_token: String,
    pub escalation_default_timeout_min: i64,
    pub protect_paths: Vec<String>,
    pub protect_self: bool,
    pub plugins: Vec<PluginConfig>,
    pub show_version: bool,
    pub show_help: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: ":9090".into(),
            policy_dir: PathBuf::from("./policies"),
            audit_log: PathBuf::from("./decisions.jsonl"),
            default_mode: PolicyMode::Enforcement,
            fail_closed: true,
            unknown_tools_deny: false,
            max_envelope_depth: 32,
            audit_sync_mode: AuditSyncMode::Every,
            audit_sync_every: 100,
            audit_rotate_bytes: 0,
            rate_limit_rps: 0.0,
            rate_limit_burst: 50.0,
            rate_limit_key_by: KeyField::Agent,
            velocity_track: false,
            velocity_key_by: KeyField::Agent,
            approver_token: String::new(),
            escalation_default_timeout_min: 15,
            protect_paths: Vec::new(),
            protect_self: false,
            plugins: Vec::new(),
            show_version: false,
            show_help: false,
        }
    }
}

/// Builds `tg-policy` system policies (`compat: true`) from protection flags.
pub fn system_policies(cfg: &Config, user_policies: &[Policy]) -> Result<Vec<Policy>, String> {
    let mut paths = Vec::new();
    let mut push_abs = |p: &Path| {
        if !p.as_os_str().is_empty() {
            if let Ok(abs) = if p.is_absolute() {
                Ok(p.to_path_buf())
            } else {
                absolute(p)
            } {
                paths.push(abs.to_string_lossy().into_owned());
            }
        }
    };
    if cfg.protect_self {
        push_abs(&cfg.policy_dir);
        push_abs(&cfg.audit_log);
        push_abs(&program_dir());
    }
    for raw in &cfg.protect_paths {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_abs(Path::new(trimmed));
        }
    }
    build_system_policies(
        &Protection {
            paths,
            unknown_tools: cfg.unknown_tools_deny,
            compat: true,
            ..Protection::default()
        },
        user_policies,
    )
    .map_err(|e| format!("tg-proxy: {e}"))
}

pub fn usage_text() -> &'static str {
    "Usage of tg-proxy:\n\
  -approver-token string           bearer token for POST /escalations/<id>/{approve,deny}\n\
  -approver-token-file string      file containing approver token (exclusive with -approver-token)\n\
  -audit-log string                JSONL audit chain path (default \"./decisions.jsonl\")\n\
  -audit-rotate-bytes int          rotate non-empty audit log before reaching this size (default 0)\n\
  -audit-sync-every int            fsync every N appends in interval mode (default 100)\n\
  -audit-sync-mode string          every | interval | none (default \"every\")\n\
  -default-mode string             shadow | enforcement (default \"enforcement\")\n\
  -escalation-default-timeout-min  default escalation timeout in minutes (default 15)\n\
  -fail-closed                     deny calls when no policies are loaded (default true)\n\
  -listen string                   host:port to bind (default \":9090\")\n\
  -max-envelope-depth int          max JSON nesting depth for /evaluate (default 32)\n\
  -plugin string                   register a plug-in binary as NAME=PATH (repeatable)\n\
  -policy-dir string               directory of YAML policies (default \"./policies\")\n\
  -protect-path string             repeatable protected path prefix (denied for writes)\n\
  -protect-paths string            comma list of protected path prefixes (denied for writes)\n\
  -protect-self                    protect policy-dir, audit-log, and binary directory\n\
  -rate-limit-burst float          per-key burst capacity (default 50)\n\
  -rate-limit-key-by string        agent_id | session_id | org_id (default \"agent_id\")\n\
  -rate-limit-rps float            per-key steady-state req/s (0 disables)\n\
  -tools-yaml string               removed in 0.9.0; SQL rules are policy files now\n\
  -unknown-tools-deny              deny tool_name not in scope.tool_names of any enforcement policy\n\
  -velocity-key-by string          agent_id | session_id | org_id (default \"agent_id\")\n\
  -velocity-track                  compute 1h/24h monetary velocity windows per key\n\
  -version                         print build version and exit\n"
}

pub fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut tools_yaml = String::new();
    let (mut tok, mut tok_file) = (String::new(), String::new());
    let (mut mode_raw, mut sync_raw) = ("enforcement".to_string(), "every".to_string());
    let (mut rl_key_raw, mut vel_key_raw) = ("agent_id".to_string(), "agent_id".to_string());
    let (mut max_depth, mut sync_every, mut rotate_raw) = (32i64, 100i64, 0i64);

    fn number<T: std::str::FromStr>(name: &str, value: &str) -> Result<T, String> {
        value
            .parse()
            .map_err(|_| format!("invalid value {value:?} for flag -{name}: parse error"))
    }

    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        let trimmed = arg.strip_prefix("--").unwrap_or(&arg[1..]);
        if matches!(trimmed, "h" | "help") {
            cfg.show_help = true;
            return Ok(cfg);
        }
        let (name, inline) = match trimmed.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (trimmed, None),
        };
        let boolean = match name {
            "fail-closed" => Some(&mut cfg.fail_closed),
            "unknown-tools-deny" => Some(&mut cfg.unknown_tools_deny),
            "velocity-track" => Some(&mut cfg.velocity_track),
            "protect-self" => Some(&mut cfg.protect_self),
            "version" => Some(&mut cfg.show_version),
            _ => None,
        };
        if let Some(flag) = boolean {
            *flag = match inline {
                Some("1" | "t" | "T" | "true" | "TRUE" | "True") | None => true,
                Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
                Some(bad) => {
                    return Err(format!(
                        "invalid boolean value {bad:?} for -{name}: parse error"
                    ))
                }
            };
            continue;
        }
        let val = match inline {
            Some(v) => v.to_string(),
            None => args
                .next()
                .cloned()
                .ok_or_else(|| format!("flag needs an argument: -{name}"))?,
        };
        match name {
            "listen" => cfg.listen = val,
            "policy-dir" => cfg.policy_dir = PathBuf::from(val),
            "audit-log" => cfg.audit_log = PathBuf::from(val),
            "default-mode" => mode_raw = val,
            "max-envelope-depth" => max_depth = number(name, &val)?,
            "audit-sync-mode" => sync_raw = val,
            "audit-sync-every" => sync_every = number(name, &val)?,
            "audit-rotate-bytes" => rotate_raw = number(name, &val)?,
            "rate-limit-rps" => cfg.rate_limit_rps = number(name, &val)?,
            "rate-limit-burst" => cfg.rate_limit_burst = number(name, &val)?,
            "rate-limit-key-by" => rl_key_raw = val,
            "velocity-key-by" => vel_key_raw = val,
            "tools-yaml" => tools_yaml = val,
            "approver-token" => tok = val,
            "approver-token-file" => tok_file = val,
            "escalation-default-timeout-min" => {
                cfg.escalation_default_timeout_min = number(name, &val)?
            }
            "protect-paths" => cfg.protect_paths.extend(
                val.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
            ),
            "protect-path" if !val.trim().is_empty() => {
                cfg.protect_paths.push(val.trim().to_string())
            }
            "protect-path" => {}
            "plugin" => {
                let pc = PluginConfig::from_option(&val).map_err(|e| format!("tg-proxy: {e}"))?;
                cfg.plugins.retain(|p| p.name != pc.name);
                cfg.plugins.push(pc);
            }
            _ => return Err(format!("flag provided but not defined: -{name}")),
        }
    }
    if cfg.show_version {
        return Ok(cfg);
    }
    if !tools_yaml.is_empty() {
        return Err(
            "tg-proxy: -tools-yaml was removed in 0.9.0; SQL rules are policy files now".into(),
        );
    }
    if !tok_file.is_empty() {
        if !tok.is_empty() {
            return Err(
                "tg-proxy: -approver-token and -approver-token-file are mutually exclusive".into(),
            );
        }
        let trimmed = fs::read_to_string(&tok_file)
            .map_err(|e| format!("tg-proxy: read -approver-token-file: {e}"))?
            .trim()
            .to_string();
        if trimmed.is_empty() {
            return Err(format!(
                "tg-proxy: -approver-token-file {tok_file:?} is empty"
            ));
        }
        cfg.approver_token = trimmed;
    } else {
        cfg.approver_token = tok;
    }
    cfg.max_envelope_depth = if max_depth < 4 {
        32
    } else {
        max_depth as usize
    };
    cfg.audit_sync_mode = match sync_raw.to_ascii_lowercase().as_str() {
        "every" => AuditSyncMode::Every,
        "interval" => AuditSyncMode::Interval,
        "none" => AuditSyncMode::None,
        _ => {
            return Err(format!(
                "tg-proxy: invalid -audit-sync-mode={sync_raw:?} (want every|interval|none)"
            ))
        }
    };
    cfg.audit_sync_every = sync_every.max(1) as u64;
    cfg.audit_rotate_bytes = rotate_raw.max(0) as u64;
    cfg.rate_limit_key_by = parse_key_field(&rl_key_raw, "-rate-limit-key-by")?;
    cfg.velocity_key_by = parse_key_field(&vel_key_raw, "-velocity-key-by")?;
    cfg.default_mode = PolicyMode::parse(&mode_raw).ok_or_else(|| {
        format!("tg-proxy: unknown -default-mode {mode_raw:?} (must be shadow|enforcement)")
    })?;
    if cfg.rate_limit_rps > 0.0 && cfg.rate_limit_burst < 1.0 {
        cfg.rate_limit_burst = 1.0;
    }
    Ok(cfg)
}

fn parse_key_field(raw: &str, flag: &str) -> Result<KeyField, String> {
    match raw {
        "agent_id" => Ok(KeyField::Agent),
        "session_id" => Ok(KeyField::Session),
        "org_id" => Ok(KeyField::Org),
        _ => Err(format!(
            "tg-proxy: invalid {flag}={raw:?} (want agent_id|session_id|org_id)"
        )),
    }
}

/// An address without a host means every address of the computer. An IPv6 socket
/// also takes IPv4 connections, except on Windows. Computers without IPv6 use IPv4.
pub fn listen(address: &str) -> std::io::Result<std::net::TcpListener> {
    use std::net::TcpListener;
    if !address.starts_with(':') {
        return TcpListener::bind(address);
    }
    let ipv4 = format!("0.0.0.0{address}");
    if cfg!(windows) {
        return TcpListener::bind(ipv4);
    }
    TcpListener::bind(format!("[::]{address}")).or_else(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied => Err(e),
        _ => TcpListener::bind(ipv4),
    })
}
