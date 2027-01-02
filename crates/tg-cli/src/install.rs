//! Shared installation settings and paths.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tg_policy::yaml_v3::{parse_yaml_documents, YamlVal};
use tg_policy::{Effect, OnAllow, OnAsk, PluginConfig, Protection, Settings};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn digest(bytes: &[u8]) -> String {
    tg_audit::sha256_prefixed(bytes)[7..].to_owned()
}

pub fn text(path: &Path) -> Result<String> {
    Ok(path.to_str().ok_or("path is not UTF-8")?.to_owned())
}

pub fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        // A file in the place of its folder also means that it does not exist.
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    read(path)?
        .map(|b| serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display()).into()))
        .transpose()
}

pub fn home() -> Option<PathBuf> {
    env_path(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
}

pub fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// The installation folder without links: its path is compared as text later.
pub fn root(dir: &str) -> Result<PathBuf> {
    let dir = if dir.is_empty() {
        default_root()?
    } else {
        dir.into()
    };
    Ok(tg_audit::real_path(&dir)?)
}

/// An option for a suggested command, quoted for the shell.
pub fn option(flag: &str, path: &Path) -> String {
    let path = path.display().to_string();
    let quoted = crate::protect::quote(&path).unwrap_or_else(|_| format!("{path:?}"));
    format!(" -{flag} {quoted}")
}

/// The option that a suggested command needs to reach this folder.
/// Without it, the command would work on the default installation.
pub fn dir_option(dir: &Path) -> String {
    if root("").is_ok_and(|default| default == dir) {
        String::new()
    } else {
        option("dir", dir)
    }
}

fn default_root() -> Result<PathBuf> {
    let legacy = home().map(|p| p.join(".config/tool-guard"));
    let native = if cfg!(windows) {
        env_path("APPDATA")
    } else if cfg!(target_os = "macos") {
        home().map(|p| p.join("Library/Application Support"))
    } else {
        env_path("XDG_CONFIG_HOME").or_else(|| home().map(|p| p.join(".config")))
    }
    .filter(|p| p.is_absolute())
    .map(|p| p.join("tool-guard"));
    let real_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if let Some(old) = legacy {
        if old.is_absolute()
            && real_dir(&old)
            && (real_dir(&old.join("policies")) || real_dir(&old.join("audit")))
            && !native.as_ref().is_some_and(|p| p.is_dir())
        {
            return Ok(old);
        }
    }
    native.ok_or_else(|| "cannot resolve a configuration folder, use -dir".into())
}

pub fn executable(p: &Path) -> bool {
    let Ok(m) = p.metadata() else { return false };
    if !m.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    }
}

pub fn hook_program(tg: &Path) -> PathBuf {
    tg.with_file_name(format!("tg-hook{}", env::consts::EXE_SUFFIX))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub agent_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
    pub program: String,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default = "plugin_timeout")]
    pub time_ms: u32,
    #[serde(default = "plugin_limit")]
    pub max_output: u32,
}
fn plugin_timeout() -> u32 {
    8000
}
fn plugin_limit() -> u32 {
    65536
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Install {
    pub install_version: u32,
    pub policies: Vec<String>,
    pub mode: String,
    pub agents: BTreeMap<String, Agent>,
    pub protect_self: bool,
    pub protect_paths: Vec<String>,
    pub unknown_tools: String,
    pub log: String,
    pub log_required: bool,
    pub on_unreadable: String,
    pub on_allow: String,
    pub on_ask: String,
    pub time_ms: u32,
    pub plugins: BTreeMap<String, Plugin>,
}

impl Default for Install {
    fn default() -> Self {
        Self {
            install_version: 1,
            policies: vec![],
            mode: "enforce".into(),
            agents: BTreeMap::new(),
            protect_self: true,
            protect_paths: vec![],
            unknown_tools: "allow".into(),
            log: "audit/calls.jsonl".into(),
            log_required: true,
            on_unreadable: "deny".into(),
            on_allow: "pass".into(),
            on_ask: "deny".into(),
            time_ms: 10000,
            plugins: BTreeMap::new(),
        }
    }
}

// Resolve YAML before deserializing so a number cannot silently become a path.
fn value(y: YamlVal) -> Result<Value> {
    Ok(match y {
        YamlVal::Bool(b) => json!(b),
        YamlVal::String(s) if !s.contains('\0') => json!(s),
        YamlVal::Int(i) => json!(i),
        YamlVal::Uint(i) => json!(i),
        YamlVal::Seq(items) => Value::Array(items.into_iter().map(value).collect::<Result<_>>()?),
        YamlVal::Map(pairs) => {
            let mut obj = serde_json::Map::new();
            for (key, item) in pairs {
                if obj.insert(key.clone(), value(item)?).is_some() {
                    return Err(format!("duplicate key {key}").into());
                }
            }
            Value::Object(obj)
        }
        _ => return Err("unexpected value in install.yaml".into()),
    })
}

// Parser errors already carry a position. Validation errors identify a key,
// rule or test instead. Point at the corresponding block in the source.
pub fn diagnostic(path: &Path, source: &str, error: impl std::fmt::Display) -> String {
    let msg = error.to_string();
    let file = path.display();
    let msg = msg.strip_prefix(&format!("{file}: ")).unwrap_or(&msg);
    if msg.contains("line ") {
        return format!("{file}: {msg}");
    }
    let hint = msg.split(", expected").next().unwrap_or(msg);
    let mut line = 1;
    let test = msg
        .split_once("tests[")
        .and_then(|(_, s)| s.split_once(']')?.0.parse::<usize>().ok());
    if let Some(n) = test {
        let mut lines = source.lines().enumerate();
        if let Some((i, _)) = lines.find(|(_, s)| s.trim_start().starts_with("tests:")) {
            let mut indent = None;
            let item = lines
                .filter(|(_, s)| {
                    let text = s.trim_start();
                    let depth = s.len() - text.len();
                    text.starts_with("- ") && *indent.get_or_insert(depth) == depth
                })
                .nth(n);
            line = item.map_or(i + 1, |(j, _)| j + 1);
        }
        return format!("{file}:{line}: {msg}");
    }
    let rule = msg
        .split_once("rule \"")
        .and_then(|(_, s)| s.split_once('"').map(|p| p.0));
    let mut in_rule = false;
    for (i, raw) in source.lines().enumerate() {
        let text = raw.trim_start();
        let text = text.strip_prefix("- ").unwrap_or(text);
        let Some((key, value)) = text.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key == "rule_id" && rule.is_some() {
            if in_rule {
                break;
            }
            in_rule = rule == Some(value.trim().trim_matches(['\'', '"']));
            if in_rule {
                line = i + 1;
            }
        } else if (rule.is_none() || in_rule)
            && hint
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| word == key)
        {
            line = i + 1;
            if !msg.contains("duplicate") {
                break;
            }
        }
    }
    format!("{file}:{line}: {msg}")
}

impl Install {
    pub fn parse_file(path: &Path, bytes: &[u8]) -> Result<Self> {
        Self::parse(bytes, path.parent())
            .map_err(|e| diagnostic(path, &String::from_utf8_lossy(bytes), e).into())
    }

    fn parse(bytes: &[u8], dir: Option<&Path>) -> Result<Self> {
        let mut docs = parse_yaml_documents(std::str::from_utf8(bytes)?)?;
        if docs.len() != 1 {
            return Err("expected one document in install.yaml".into());
        }
        let obj = value(docs.remove(0))?;
        if obj["install_version"] != 1 {
            return Err("expected install_version: 1".into());
        }
        // Each key can be decoded alone because omitted settings have defaults.
        let mut cfg: Self = Self::deserialize(&obj).map_err(|e| {
            if let Some(map) = obj.as_object() {
                for (key, value) in map {
                    if Self::deserialize(json!({key:value})).is_err() {
                        return format!("{key}: {e}");
                    }
                }
            }
            e.to_string()
        })?;
        // An older, hand-written file may have relied on the former default.
        if obj.get("log").is_none() {
            if let Some(previous) = dir.and_then(|d| crate::apply::manifest(d).ok().flatten()) {
                if previous.settings.log == "audit/claude.jsonl" {
                    cfg.log = previous.settings.log;
                }
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.policies.is_empty() || self.policies.iter().any(|s| s.trim().is_empty()) {
            return Err("policies must name at least one file or folder".into());
        }
        if self.agents.is_empty() {
            return Err("agents must name at least one agent".into());
        }
        for (name, agent) in &self.agents {
            crate::protect::agent(name)?;
            if agent.agent_id.trim().is_empty() {
                return Err("empty agent_id".into());
            }
        }
        if !(100..=20000).contains(&self.time_ms) {
            return Err("time_ms must be 100 to 20000".into());
        }
        for (name, key, choices) in [
            ("mode", &self.mode, "enforce watch"),
            ("unknown_tools", &self.unknown_tools, "allow deny"),
            ("on_unreadable", &self.on_unreadable, "allow ask deny"),
            ("on_allow", &self.on_allow, "pass approve"),
            ("on_ask", &self.on_ask, "deny ask"),
        ] {
            if !choices.split_whitespace().any(|s| s == key) {
                return Err(format!("invalid {name}: {key}").into());
            }
        }
        for (name, plugin) in &self.plugins {
            if name.is_empty()
                || plugin.program.is_empty()
                || plugin.time_ms == 0
                || plugin.max_output == 0
                || plugin.env.iter().any(|s| s.is_empty() || s.contains('='))
            {
                return Err(format!("invalid plugin {name:?}").into());
            }
        }
        Ok(())
    }

    // JSON collections are also YAML flow collections. Keep the scalar switches easy to edit.
    pub fn yaml(&self) -> Result<Vec<u8>> {
        let mut out = String::from("install_version: 1\n");
        for (k, v) in serde_json::to_value(self)?.as_object().unwrap() {
            if k == "install_version" {
                continue;
            }
            let s = match v {
                Value::String(s) if k != "log" => s.clone(),
                _ => v.to_string(),
            };
            out.push_str(&format!("{k}: {s}\n"));
        }
        if Self::parse(out.as_bytes(), None)? != *self {
            return Err("cannot encode install.yaml".into());
        }
        Ok(out.into_bytes())
    }

    // Patch the collection in place. Only publish a patch that decodes to the full plan.
    pub fn patch(&self, dir: &Path, old: &Self, original: &[u8], name: &str) -> Result<Vec<u8>> {
        let item = format!("{name}: {}", json!(self.agents[name]));
        let mut yaml = std::str::from_utf8(original)?.to_owned();
        let nl = if yaml.contains("\r\n") { "\r\n" } else { "\n" };
        let mut hint = String::from("Update these entries in install.yaml and retry.");
        if !old.agents.contains_key(name) {
            hint.push_str(&format!("\nagents:\n  {item}"));
            let mut offset = 0;
            for line in yaml.split_inclusive('\n') {
                offset += line.len();
                let Some(rest) = line.strip_prefix("agents:") else {
                    continue;
                };
                let tail = rest.trim_start();
                if tail.starts_with('{') {
                    yaml.insert_str(offset - tail.len() + 1, &format!("{item}, "));
                } else {
                    let child = yaml[offset..]
                        .lines()
                        .find(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
                        .unwrap_or("");
                    let indent = &child[..child.len() - child.trim_start().len()];
                    yaml.insert_str(offset, &format!("{indent}{item}{nl}"));
                }
                break;
            }
        }
        for (key, before, after) in [
            ("protect_paths", &old.protect_paths, &self.protect_paths),
            ("policies", &old.policies, &self.policies),
        ] {
            if before == after {
                continue;
            }
            let line = format!("{key}: {}", json!(after));
            hint.push_str(&format!("\n{line}"));
            let previous = format!("{key}: {}", json!(before));
            if let Some((start, _)) = yaml
                .match_indices(&previous)
                .find(|(i, _)| *i == 0 || yaml[..*i].ends_with('\n'))
            {
                yaml.replace_range(start..start + previous.len(), &line);
            } else if before.is_empty() {
                yaml.push_str(&format!("{nl}{line}{nl}"));
            }
        }
        if Self::parse(yaml.as_bytes(), Some(dir)).is_ok_and(|v| v == *self) {
            return Ok(yaml.into_bytes());
        }
        Err(hint.into())
    }

    pub fn log_path(&self, dir: &Path) -> Result<String> {
        if self.log.is_empty() {
            Ok(String::new())
        } else {
            text(&dir.join(&self.log))
        }
    }

    pub fn settings(&self, dir: &Path, files: &[PathBuf]) -> Result<(Settings, Protection)> {
        self.validate()?;
        let mut protection = Protection {
            unknown_tools: self.unknown_tools == "deny",
            own_commands: self.protect_self,
            ..Protection::default()
        };
        let mut paths = Vec::new();
        for path in &self.protect_paths {
            if path.is_empty() {
                return Err("empty protected path".into());
            }
            paths.push(text(&dir.join(path))?);
        }
        let log = self.log_path(dir)?;
        let log_path =
            tg_audit::resolve_log_path(Path::new(&log), self.protect_self.then_some(&mut paths))?;
        if Path::new(&log).ancestors().any(Path::is_symlink) {
            eprintln!("the log {log} is a symbolic link; calls are recorded in {log_path}");
        }
        if self.protect_self {
            let tg = env::current_exe()?;
            let llm = tg.with_file_name(format!("llm-classify{}", env::consts::EXE_SUFFIX));
            paths.extend([
                text(dir)?,
                text(&tg)?,
                text(&hook_program(&tg))?,
                text(&llm)?,
            ]);
            for plugin in self.plugins.values() {
                paths.push(text(&dir.join(&plugin.program))?);
            }
            if let Some(home) = home() {
                protection.folder = text(&home.join(".claude"))?;
                // Claude Code lets its agent write plans and notes.
                protection.open = vec!["plans".into(), "projects/*/memory".into()];
            }
            for file in files {
                paths.push(text(file.parent().ok_or("missing policy folder")?)?);
            }
            for name in self.agents.keys() {
                let agent = crate::protect::agent(name)?;
                if let Ok(config) = agent.config("") {
                    paths.extend(agent.protected_files(&config)?);
                }
            }
        }
        paths.sort();
        paths.dedup();
        protection.paths = paths;
        let user_home = text(&home().unwrap_or_default())?;
        let mut settings = Settings {
            home: user_home.clone(),
            shell_home: user_home,
            watch: self.mode == "watch",
            agent_ids: self
                .agents
                .iter()
                .map(|(k, v)| (k.clone(), v.agent_id.clone()))
                .collect(),
            log_path,
            log_required: self.log_required && !self.log.is_empty(),
            windows_paths: cfg!(windows),
            fold_paths: cfg!(target_os = "macos"),
            on_unreadable: match self.on_unreadable.as_str() {
                "allow" => Effect::Allow,
                "ask" => Effect::Escalate,
                _ => Effect::Deny,
            },
            time_ms: self.time_ms,
            program_dir: tg_policy::program_dir(),
            ..Settings::default()
        };
        if self.on_allow == "approve" {
            settings.on_allow = OnAllow::Approve;
        }
        if self.on_ask == "ask" {
            settings.on_ask = OnAsk::Ask;
        }
        for (name, p) in &self.plugins {
            let path = dir.join(&p.program);
            if !executable(&path) {
                return Err(format!("{} is not executable", path.display()).into());
            }
            settings.plugins.push(PluginConfig {
                name: name.clone(),
                path: text(&path)?,
                env: p.env.clone(),
                sha256: digest(&fs::read(path)?),
                time_ms: p.time_ms,
                max_output: p.max_output,
            });
        }
        Ok((settings, protection))
    }
}

pub fn mkdir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    Ok(())
}

fn private_file() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.read(true).write(true);
    opts
}

pub fn lock(path: &Path) -> Result<File> {
    mkdir(path.parent().ok_or("missing lock folder")?)?;
    let file = private_file().create(true).open(path)?;
    file.try_lock()
        .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    Ok(file)
}

pub fn mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = path.metadata() {
            return m.permissions().mode() & 0o777;
        }
    }
    let _ = path;
    0o600
}

fn replace(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    for _ in 0..10 {
        match fs::rename(src, dst) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            r => return r,
        }
    }
    fs::rename(src, dst)
}

pub struct Staged(pub PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn stage(path: &Path, data: &[u8], mode: u32) -> Result<Staged> {
    let dir = path.parent().ok_or("missing parent folder")?;
    mkdir(dir)?;
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    // Never follow or truncate a leftover staging file.
    let (mut file, tmp) = (0..32)
        .find_map(|n| {
            let mut candidate = name.clone();
            if n != 0 {
                candidate.push(format!(".{}.{n}", std::process::id()));
            }
            match private_file().create_new(true).open(&candidate) {
                Ok(f) => Some(Ok((f, Staged(candidate.into())))),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => None,
                Err(e) => Some(Err(e)),
            }
        })
        .ok_or("no free staging file")??;
    file.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    let _ = mode;
    file.sync_all()?;
    Ok(tmp)
}

struct Change {
    path: PathBuf,
    before: Option<Vec<u8>>,
    staged: Option<Staged>,
    old_mode: u32,
}

#[derive(Default)]
pub struct Changes(Vec<Change>);

impl Changes {
    pub fn put(&mut self, path: &Path, bytes: &[u8]) -> Result<()> {
        self.queue(path, Some(bytes), mode(path))
    }

    pub fn queue(&mut self, path: &Path, data: Option<&[u8]>, permissions: u32) -> Result<()> {
        if path.is_symlink() {
            return Err(format!("unexpected link: {}", path.display()).into());
        }
        if self.0.iter().any(|c| c.path == path) {
            return Err(format!("conflicting paths: {}", path.display()).into());
        }
        let before = read(path)?;
        if before.as_deref() == data {
            return Ok(());
        }
        let staged = data.map(|b| stage(path, b, permissions)).transpose()?;
        if path
            .file_name()
            .is_some_and(|n| n == "active.tgp" || n == "previous.tgp")
        {
            if let Some(tmp) = &staged {
                check_rules(fs::read(&tmp.0)?)?;
            }
        }
        self.0.push(Change {
            path: path.into(),
            before,
            staged,
            old_mode: mode(path),
        });
        Ok(())
    }

    // Every destination keeps its old name until the replacement is durable.
    // In particular, copy active to previous, never move it out of the hook's way.
    pub fn commit(self) -> Result<()> {
        for (i, c) in self.0.iter().enumerate() {
            if let Err(e) = c.publish(i) {
                for old in self.0[..i].iter().rev() {
                    if let Err(restore) = old.restore() {
                        eprintln!("cannot restore {}: {restore}", old.path.display());
                    }
                }
                return Err(format!("{}: {e}", c.path.display()).into());
            }
            #[cfg(unix)]
            if let Ok(dir) = File::open(c.path.parent().unwrap()) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

impl Change {
    fn publish(&self, _index: usize) -> Result<()> {
        if read(&self.path)? != self.before {
            return Err(format!("{} changed during installation", self.path.display()).into());
        }
        #[cfg(debug_assertions)]
        if option_env!("TG_INSTALL_TEST_BUILD").is_some()
            && env::var("TG_INSTALL_STOP").ok().as_deref() == Some(&_index.to_string())
        {
            std::process::exit(91);
        }
        self.replace_with(self.staged.as_ref())
    }

    fn replace_with(&self, staged: Option<&Staged>) -> Result<()> {
        match staged {
            Some(tmp) => replace(&tmp.0, &self.path)?,
            None => fs::remove_file(&self.path)?,
        }
        Ok(())
    }

    fn restore(&self) -> Result<()> {
        let tmp = self
            .before
            .as_ref()
            .map(|b| stage(&self.path, b, self.old_mode))
            .transpose()?;
        self.replace_with(tmp.as_ref())
    }
}

pub fn check_rules(bytes: Vec<u8>) -> Result<(&'static str, bool, String)> {
    use tg_policy::format::*;
    let view = ParsedFile::open(&bytes)?;
    let watch = view.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 6) & TG_SET_WATCH != 0;
    // Only approved policies reach the file. System policies alone do not count.
    let enforcing = (0..view.sections[TG_S_POLICIES].count).any(|i| {
        view.word(TG_S_POLICIES, i, POLICY_WORDS, 5) == TG_ENFORCE
            && view.word(TG_S_POLICIES, i, POLICY_WORDS, 6) & TG_POL_SYSTEM == 0
            && view.word(TG_S_POLICIES, i, POLICY_WORDS, 16) != 0
    });
    let log = view
        .check_text(view.text_ref(TG_S_SETTINGS, 0, SETTINGS_WORDS, 4), "log")?
        .to_owned();
    tg_engine::Engine::open(bytes)?;
    Ok((if watch { "watch" } else { "enforce" }, enforcing, log))
}
