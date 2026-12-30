//! Manage one PreToolUse entry and its reversible, config-adjacent state.
use crate::apply;
use crate::flags::{FlagSet, ParseOutcome, ParsedFlags};
use crate::install::*;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const STARTER: &str = include_str!("../../../policies/coding_agent_shell.yaml");
const BASELINE: &str = "policies/coding_agent_shell.yaml";

#[derive(PartialEq)]
enum Form {
    Args,
    Line,
    NamedLine,
}
pub struct AgentSpec {
    name: &'static str,
    file: &'static str,
    env_dir: Option<&'static str>,
    settings: &'static str,
    group: &'static str,
    form: Form,
    notice: &'static str,
}
const AGENTS: &[AgentSpec] = &[
    AgentSpec {
        name: "claude",
        file: ".claude/settings.json",
        env_dir: None,
        settings: "settings.json",
        group: "hooks",
        form: Form::Args,
        notice: "",
    },
    AgentSpec {
        name: "codex",
        file: ".codex/hooks.json",
        env_dir: Some("CODEX_HOME"),
        settings: "config.toml",
        group: "hooks",
        form: Form::Line,
        notice: concat!(
            "Enable features.hooks in config.toml and restart Codex after installation. ",
            "Open /hooks to review and trust the Tool Guard PreToolUse command after each change.",
        ),
    },
    AgentSpec {
        name: "antigravity",
        file: ".gemini/config/hooks.json",
        env_dir: None,
        settings: "settings.json",
        group: "tool-guard",
        form: Form::NamedLine,
        notice: "",
    },
];

pub fn agent(name: &str) -> Result<&'static AgentSpec> {
    AGENTS.iter().find(|a| a.name == name).ok_or_else(|| {
        format!("unsupported agent {name:?}, choose claude, codex or antigravity").into()
    })
}

fn suffix(path: &Path, s: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(s);
    p.into()
}
fn state_path(p: &Path) -> PathBuf {
    suffix(p, ".tool-guard-state.json")
}
fn backup_path(p: &Path) -> PathBuf {
    suffix(p, ".tool-guard.bak")
}

impl AgentSpec {
    pub fn config(&self, override_path: &str) -> Result<PathBuf> {
        let path = if !override_path.is_empty() {
            PathBuf::from(override_path)
        } else if let Some(dir) = self.env_dir.and_then(env_path) {
            dir.join("hooks.json")
        } else {
            home()
                .ok_or("cannot find home folder, use -config")?
                .join(self.file)
        };
        Ok(std::path::absolute(path)?)
    }
    pub fn protected_files(&self, config: &Path) -> Result<Vec<String>> {
        let mut files = vec![
            text(config)?,
            text(&backup_path(config))?,
            text(&state_path(config))?,
            text(&config.with_file_name(self.settings))?,
        ];
        if self.form == Form::NamedLine {
            if let Some(h) = home() {
                files.push(text(&h.join(".gemini/antigravity-cli/settings.json"))?);
            }
        }
        if let Ok(Some(state)) = read_json::<Value>(&state_path(config)) {
            if let Some(cmd) = state["command"].as_str().filter(|s| !s.is_empty()) {
                files.push(cmd.to_string());
            }
        }
        Ok(files)
    }
    fn handler(&self, program: &str, args: &[String], block: bool) -> Result<Value> {
        let mut h = json!({"type":"command","command":program,"timeout":30});
        if self.form == Form::Args {
            h["args"] = json!(args);
            if block {
                h["onFailure"] = json!("block");
            }
        } else {
            let words = std::iter::once(program).chain(args.iter().map(String::as_str));
            let line = words.map(quote).collect::<Result<Vec<_>>>()?.join(" ");
            h["command"] = json!(line);
            if cfg!(windows) && self.form == Form::Line {
                h["commandWindows"] = json!(line);
            }
        }
        Ok(h)
    }
    fn groups<'a>(&self, root: &'a mut Value) -> Result<&'a mut Vec<Value>> {
        let obj = root.as_object_mut().ok_or("expected a JSON object")?;
        let hooks = obj
            .entry(self.group)
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("hook group must be an object")?;
        hooks
            .entry("PreToolUse")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| "PreToolUse must be an array".into())
    }
    fn disabled(&self, root: &Value) -> bool {
        self.form == Form::Args && root["disableAllHooks"] == true
    }
}

pub fn quote(s: &str) -> Result<String> {
    if s.contains(['\r', '\n', '\0']) {
        return Err("invalid character in hook path".into());
    }
    #[cfg(windows)]
    let normalized = s.replace('\\', "/");
    #[cfg(windows)]
    let s = normalized.as_str();
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/:".contains(&b))
    {
        return Ok(s.to_owned());
    }
    if cfg!(windows) {
        if s.contains(['"', '%', '!']) {
            return Err("hook path cannot be quoted safely on Windows".into());
        }
        if s.contains(['$', '`']) {
            return Err("hook path contains a shell expansion".into());
        }
        Ok(format!("\"{s}\""))
    } else {
        Ok(format!("'{}'", s.replace('\'', "'\"'\"'")))
    }
}

fn wait(
    child: &mut std::process::Child,
    seconds: u64,
    label: &str,
) -> Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if start.elapsed() >= Duration::from_secs(seconds) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{label} exceeded {seconds} seconds").into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn matcher_warning(value: &Value) -> Option<String> {
    (!matches!(value.as_str(), Some("" | "*" | ".*")) && !value.is_null())
        .then(|| format!("The hook only runs for tools matching {value}."))
}

fn version() -> Result<(u32, u32, u32)> {
    let start = |program| {
        Command::new(program)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
    };
    // On Windows "claude" finds only claude.exe. npm installs claude.cmd.
    let mut child = start("claude")
        .or_else(|e| {
            if cfg!(windows) {
                start("claude.cmd")
            } else {
                Err(e)
            }
        })
        .map_err(|e| format!("cannot check Claude Code version: {e}"))?;
    wait(&mut child, 5, "Claude Code version check")?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err("Claude Code version check failed".into());
    }
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find_map(|word| {
            let mut parts = word
                .trim_start_matches(|c: char| !c.is_ascii_digit())
                .split('.');
            let (major, minor, patch) = (parts.next()?, parts.next()?, parts.next()?);
            let patch = patch.split(|c: char| !c.is_ascii_digit()).next()?;
            Some((
                major.parse().ok()?,
                minor.parse().ok()?,
                patch.parse().ok()?,
            ))
        })
        .ok_or_else(|| "cannot parse Claude Code version".into())
}

fn words(handler: &Value) -> Option<Vec<String>> {
    let command = handler["command"].as_str()?;
    if let Some(args) = handler["args"].as_array() {
        let mut words = vec![command.to_owned()];
        for arg in args {
            words.push(arg.as_str()?.to_owned());
        }
        Some(words)
    } else {
        shlex::split(command)
    }
}

fn is_hook(program: &str) -> bool {
    program
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|s| s == "tg-hook" || s.eq_ignore_ascii_case("tg-hook.exe"))
}
fn managed(h: &Value) -> bool {
    words(h).is_some_and(|w| {
        w.first().is_some_and(|p| is_hook(p))
            || w.windows(2).any(|a| {
                a == ["-agent-id", "tool-guard-claude"] || a == ["--agent-id", "tool-guard-claude"]
            })
            || w.iter()
                .any(|s| s == "-agent-id=tool-guard-claude" || s == "--agent-id=tool-guard-claude")
    })
}

#[derive(Clone, Copy)]
struct Entry(usize, usize);
fn find(groups: &[Value]) -> Result<Option<Entry>> {
    let mut entry = None;
    for (i, g) in groups.iter().enumerate() {
        if let Some(handlers) = g["hooks"].as_array() {
            for (j, h) in handlers.iter().enumerate() {
                if managed(h) && entry.replace(Entry(i, j)).is_some() {
                    return Err("multiple managed hooks, keep one before continuing".into());
                }
            }
        }
    }
    Ok(entry)
}

fn remove(groups: &mut Vec<Value>, Entry(i, j): Entry) {
    let group = &mut groups[i];
    let handlers = group["hooks"].as_array_mut().unwrap();
    handlers.remove(j);
    if handlers.is_empty()
        && group
            .as_object()
            .unwrap()
            .keys()
            .all(|k| k == "hooks" || k == "matcher")
    {
        groups.remove(i);
    }
}

fn settings_json(bytes: &[u8]) -> serde_json::Result<Value> {
    if bytes.trim_ascii().is_empty() {
        Ok(json!({}))
    } else {
        serde_json::from_slice(bytes)
    }
}

fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(v)?;
    bytes.push(b'\n');
    Ok(bytes)
}

struct Profile {
    agent: &'static AgentSpec,
    path: PathBuf,
    target: PathBuf,
    raw: Option<Vec<u8>>,
    config: Value,
    state: Option<Value>,
    entry: Option<Entry>,
    previous_live: bool,
}

impl Profile {
    fn load(agent: &'static AgentSpec, path: PathBuf) -> Result<Self> {
        let target = if path.is_symlink() {
            path.canonicalize()?
        } else {
            path.clone()
        };
        let raw = read(&target)?;
        let mut config = settings_json(raw.as_deref().unwrap_or_default())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let entry = agent
            .groups(&mut config)
            .and_then(|g| find(g))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut state: Option<Value> = read_json(&state_path(&path))?;
        if let Some(s) = &state {
            if !matches!(s["version"].as_u64(), Some(1..=3))
                || s["target"] != agent.name
                || s["config_path"] != text(&path)?
            {
                return Err("invalid or unrelated protection state".into());
            }
        }
        // State is published before the new hook. During undo the old hook
        // returns first. The live command identifies the side of that boundary.
        let mut previous_live = false;
        if let (Some(s), Some(Entry(i, j))) = (&state, entry) {
            if s["version"] == 3
                && s["previous_entry"] == config[agent.group]["PreToolUse"][i]["hooks"][j]
                && s["previous_state"].is_object()
            {
                previous_live = true;
                let mut old = s["previous_state"].clone();
                let hash = digest(raw.as_deref().unwrap_or_default());
                if old["installed_sha256"] != hash {
                    old["exact_restore_safe"] =
                        json!(s["exact_restore_safe"] == true && s["undo_sha256"] == hash);
                    old["installed_sha256"] = json!(hash);
                }
                state = Some(old);
            }
        }
        Ok(Self {
            agent,
            path,
            target,
            raw,
            config,
            state,
            entry,
            previous_live,
        })
    }

    fn original(&self) -> &[u8] {
        self.raw.as_deref().unwrap_or_default()
    }
    fn handler(&self) -> Result<&Value> {
        let Entry(i, j) = self.entry.ok_or("managed hook is missing")?;
        Ok(&self.config[self.agent.group]["PreToolUse"][i]["hooks"][j])
    }
    fn matcher(&self) -> Value {
        self.entry
            .map(|Entry(i, _)| self.config[self.agent.group]["PreToolUse"][i]["matcher"].clone())
            .unwrap_or(json!(""))
    }
    /// The option that a suggested command needs to reach these settings.
    fn config_option(&self) -> String {
        if self.agent.config("").is_ok_and(|p| p == self.path) {
            String::new()
        } else {
            option("config", &self.path)
        }
    }

    fn directory(&self, dir: &str) -> Result<PathBuf> {
        if let Some(s) = self.state.as_ref().filter(|_| dir.is_empty()) {
            let audit = s["audit_path"]
                .as_str()
                .and_then(|s| Path::new(s).parent()?.parent()?.to_str());
            if let Some(p) = s["install_dir"].as_str().or(audit) {
                return root(p);
            }
        }
        root(dir)
    }

    fn backup(&self) -> Result<PathBuf> {
        let first = backup_path(&self.path);
        if let Some(s) = &self.state {
            if s["backup_path"] == text(&first)? {
                return Ok(first);
            }
            if let Some(hash) = s["backup_sha256"].as_str() {
                let next = suffix(&first, &format!(".{hash}"));
                if hash.len() == 64
                    && hash.bytes().all(|c| c.is_ascii_hexdigit())
                    && s["backup_path"] == text(&next)?
                {
                    return Ok(next);
                }
            }
            return Err("unexpected backup path".into());
        }
        // A later installation may start from different user settings.
        if let Some(raw) = &self.raw {
            if read(&first)?.is_some_and(|old| &old != raw) {
                return Ok(suffix(&first, &format!(".{}", digest(raw))));
            }
        }
        Ok(first)
    }

    fn plan(
        &self,
        verb: &str,
        proposed: &Value,
        policy: &str,
        rules: &str,
        mode: &str,
    ) -> Result<i32> {
        let mut plan = json!({"action":verb,"target":self.agent.name,"apply":false,"changed":proposed!=&self.config,
            "config_path":self.path,"backup_path":self.backup()?,"proposed_config":proposed,
            "rules_path":rules,"rules_ok":!rules.is_empty(),"mode":mode});
        if !policy.is_empty() {
            plan["policy_path"] = json!(policy);
        }
        plan["message"] = json!("Preview only. Review the proposed settings and repeat the command with -apply to save them.");
        println!("{}", serde_json::to_string_pretty(&plan)?);
        Ok(0)
    }

    fn update(&self, changes: &mut Changes, bytes: Option<&[u8]>, permissions: u32) -> Result<()> {
        if read(&self.target)? != self.raw {
            return Err("settings changed during installation".into());
        }
        changes.queue(&self.target, bytes, permissions)
    }

    fn unprotect(&self, apply: bool) -> Result<i32> {
        let s = self.state.as_ref().ok_or("no managed installation found")?;
        let path = state_path(&self.path);
        let Some(entry) = self.entry else {
            let restored = match &self.raw {
                None => s["original_existed"] == false,
                Some(b) => {
                    let hash = digest(b);
                    s["backup_sha256"] == hash
                        || s["removed_sha256"] == hash
                        || (s["version"] != 3
                            && s["original_existed"] == true
                            && read(&self.backup()?)? == self.raw)
                }
            };
            if !restored {
                return Err("managed hook is missing, refusing removal".into());
            }
            if !apply {
                return self.plan("unprotect", &self.config, "", "", "");
            }
            let mut changes = Changes::default();
            changes.queue(&path, None, 0o600)?;
            changes.commit()?;
            println!("The hook was already removed. Cleared its installation state.");
            return Ok(0);
        };
        let mut config = self.config.clone();
        remove(self.agent.groups(&mut config)?, entry);
        let exact =
            s["exact_restore_safe"] == true && s["installed_sha256"] == digest(self.original());
        let mut permissions = mode(&self.target);
        let bytes = if exact && s["original_existed"] == false {
            config = json!({});
            None
        } else if exact && s["original_existed"] == true {
            let backup = self.backup()?;
            let bytes = fs::read(backup)?;
            if let Some(hash) = s["backup_sha256"].as_str() {
                if hash != digest(&bytes) {
                    return Err("original backup has changed".into());
                }
            }
            config = settings_json(&bytes)?;
            permissions = s["original_mode"].as_u64().unwrap_or(0o600) as u32 & 0o777;
            Some(bytes)
        } else {
            Some(encode(&config)?)
        };
        if !apply {
            return self.plan("unprotect", &config, "", "", "");
        }
        if !exact {
            // A merge can produce different bytes from the original backup.
            let mut pending = s.clone();
            pending["removed_sha256"] = json!(digest(bytes.as_deref().unwrap()));
            let mut record = Changes::default();
            record.put(&path, &encode(&pending)?)?;
            record.commit()?;
        }
        let mut changes = Changes::default();
        self.update(&mut changes, bytes.as_deref(), permissions)?;
        changes.queue(&path, None, 0o600)?;
        changes.commit()?;
        let action = match (exact, bytes.is_some()) {
            (true, false) => "removed the settings file created by Tool Guard",
            (true, true) => "restored the original settings",
            _ => "kept your other settings",
        };
        println!(
            "Removed the {} hook and {action} at {}. Restart the agent to reload its settings.",
            self.agent.name,
            self.path.display()
        );
        Ok(0)
    }
}

impl Profile {
    fn probe(&self, exe: &str) -> Result<()> {
        use std::io::Read;
        let policy = tg_policy::Protection {
            unknown_tools: true,
            ..Default::default()
        };
        let system = tg_policy::system_policies(&policy, &[])?;
        let bytes = tg_policy::compile(&[], &system, &Default::default(), true)?;
        let temp = std::env::temp_dir().join(format!("tg-status-{}", std::process::id()));
        let rules = stage(&temp, &bytes, 0o600)?;
        let input = if self.agent.form == Form::NamedLine {
            r#"{"toolCall":{"name":"status_check","args":{}}}"#
        } else {
            r#"{"tool_name":"status_check","tool_input":{}}"#
        };
        // Files keep the timeout effective even if a child inherits the output.
        let request = stage(&temp, input.as_bytes(), 0o600)?;
        let response = stage(&temp, &[], 0o600)?;
        let sink = fs::File::options().write(true).open(&response.0)?;
        let mut cmd = Command::new(exe);
        cmd.arg("-rules")
            .arg(&rules.0)
            .args(["-agent", self.agent.name])
            .stdin(fs::File::open(&request.0)?)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if self.agent.form == Form::Line {
            cmd.stderr(sink);
        } else {
            cmd.stdout(sink);
        }
        let code = wait(&mut cmd.spawn()?, 2, "Hook check")?.code();
        let mut answer = String::new();
        fs::File::open(&response.0)?
            .take(4097)
            .read_to_string(&mut answer)?;
        let result = serde_json::from_str::<Value>(&answer).unwrap_or_default();
        let reason = "This tool is not named in any policy.";
        let hook = &result["hookSpecificOutput"];
        let denied = match self.agent.form {
            Form::Args => {
                code == Some(0)
                    && hook["hookEventName"] == "PreToolUse"
                    && hook["permissionDecision"] == "deny"
                    && hook["permissionDecisionReason"] == reason
            }
            Form::NamedLine => {
                code == Some(0) && result["decision"] == "deny" && result["reason"] == reason
            }
            Form::Line => code == Some(2) && answer.trim() == reason,
        };
        if !denied || answer.len() > 4096 {
            return Err("The hook did not deny the test call as expected.".into());
        }
        Ok(())
    }

    fn hooks_disabled(&self) -> Result<bool> {
        if self.agent.disabled(&self.config) {
            return Ok(true);
        }
        let codex_off = |file: &Path| -> Result<bool> {
            let Some(bytes) = read(file)? else {
                return Ok(false);
            };
            let doc = toml_edit::Document::parse(std::str::from_utf8(&bytes)?)
                .map_err(|_| "invalid Codex config.toml")?;
            Ok(doc
                .get("features")
                .and_then(|f| f.get("hooks"))
                .and_then(|h| h.as_bool())
                == Some(false))
        };
        if self.agent.form == Form::Line && codex_off(&self.path.with_file_name("config.toml"))? {
            return Ok(true);
        }
        for dir in std::env::current_dir()?.ancestors() {
            match self.agent.form {
                Form::Args => {
                    for file in [".claude/settings.json", ".claude/settings.local.json"] {
                        if let Some(bytes) = read(&dir.join(file))? {
                            if self.agent.disabled(&settings_json(&bytes)?) {
                                return Ok(true);
                            }
                        }
                    }
                }
                Form::Line if codex_off(&dir.join(".codex/config.toml"))? => return Ok(true),
                _ => {}
            }
            if dir.join(".git").exists() {
                break;
            }
        }
        Ok(false)
    }

    fn status(&self, dir: &str) -> Result<i32> {
        let mut out = json!({"target":self.agent.name,"config_path":self.path,"protected":false,
            "hook_ok":false,"executable_ok":false,"policy_ok":false,"rules_ok":false,
            "rules_path":"","mode":null,"needs_apply":false,"hooks_disabled":self.hooks_disabled()?});
        let name = self.agent.name;
        let config = self.config_option();
        let folder = self
            .directory(dir)
            .map(|d| dir_option(&d))
            .unwrap_or_default();
        let Some(s) = &self.state else {
            out["message"] = json!(format!(
                "No managed hook found. Run tg protect {name}{config}{folder} to preview installation."
            ));
            println!("{out}");
            return Ok(3);
        };
        let legacy = s["version"] != 3;
        let policy = s["policy_path"].as_str().unwrap_or("");
        let program = s["command"]
            .as_str()
            .ok_or("missing command in protection state")?;
        let current = self.handler().ok();
        let warning = matcher_warning(&self.matcher());
        let mut hook_ok = warning.is_none()
            && if legacy {
                current.is_some_and(|h| {
                    h["type"] == "command"
                        && h["command"] == program
                        && h["args"] == s["args"]
                        && h["async"] != true
                        && h["asyncRewake"] != true
                        && h["if"].is_null()
                })
            } else {
                current == s.get("handler") && current.is_some() && self.matcher() == s["matcher"]
            };
        let invocation = current.and_then(words).unwrap_or_default();
        let exe = invocation.first().map_or("", String::as_str);
        let executable_ok = executable(Path::new(exe));
        let mut moved = false;
        let (rules_ok, policy_ok) = if legacy {
            (
                false,
                tg_policy::load_file(Path::new(policy)).is_ok_and(|p| {
                    p.status == tg_policy::PolicyStatus::Approved
                        && p.mode == tg_policy::PolicyMode::Enforcement
                        && p.rules.iter().any(|r| r.enabled != Some(false))
                }),
            )
        } else {
            let folder = self.directory(dir)?;
            let path = folder.join("active.tgp");
            // The folder may have become a link after the installation.
            let same = |file: &str| {
                let real = tg_audit::real_path(file.as_ref());
                Path::new(file) == path || real.is_ok_and(|real| real == path)
            };
            hook_ok &= s["rules_path"].as_str().is_some_and(same)
                && is_hook(exe)
                && Path::new(exe).is_absolute()
                && Path::new(exe) == Path::new(program)
                && matches!(invocation.as_slice(), [_, flag, file, agent, target]
                    if flag == "-rules" && same(file) && agent == "-agent" && target == name);
            let meta = apply::manifest(&folder).ok().flatten();
            let rules = fs::read(&path).ok();
            let matches = meta
                .as_ref()
                .is_some_and(|m| rules.as_ref().is_some_and(|b| m.matches(b)));
            let checked = rules.and_then(|b| check_rules(b).ok());
            if let Some((mode, _, log)) = &checked {
                out["audit_path"] = json!(log);
                out["mode"] = json!(mode);
                if let Some(m) = &meta {
                    let configured = m.settings.log_path(&folder)?;
                    let real = tg_audit::resolve_log_path(Path::new(&configured), None);
                    moved = real.as_ref().ok() != Some(log);
                }
            }
            out["rules_path"] = json!(path);
            out["needs_apply"] =
                json!(moved || !matches || !meta.as_ref().is_some_and(|m| m.current(&folder)));
            if let Some(first) = meta.and_then(|m| m.settings.policies.into_iter().next()) {
                out["policy_path"] = json!(folder.join(first));
            }
            (matches && checked.is_some(), checked.is_some_and(|r| r.1))
        };
        if self.agent.form == Form::Line {
            out["trust_checked"] = json!(false);
        }
        let failure = if hook_ok && executable_ok && !legacy {
            self.probe(exe)
                .err()
                .map(|e| format!("Cannot verify the hook. {e}"))
        } else {
            None
        };
        let executable_ok = executable_ok && failure.is_none();
        let installed = !moved
            && hook_ok
            && executable_ok
            && policy_ok
            && (legacy || (rules_ok && out["mode"] == "enforce"))
            && out["hooks_disabled"] == false;
        out["protected"] = json!(installed);
        out["hook_ok"] = json!(hook_ok);
        out["rules_ok"] = json!(rules_ok);
        out["executable_ok"] = json!(executable_ok);
        out["policy_ok"] = json!(policy_ok);
        if out["policy_path"].is_null() {
            out["policy_path"] = json!(policy);
        }
        out["drifted"] = json!(s["installed_sha256"] != digest(self.original()));
        out["message"] = json!(if let Some(line) = warning.as_deref() {
            line.to_owned()
        } else if out["hooks_disabled"] == true {
            "Hooks are disabled. Enable them in the agent settings and check again.".to_owned()
        } else if let Some(message) = failure.as_deref() {
            message.to_owned()
        } else if !hook_ok || !executable_ok {
            format!("The hook or its program is missing or changed. Check the paths and run tg protect {name}{config}{folder} to preview installation.")
        } else if !legacy && !rules_ok {
            format!("The active rules are invalid or do not match active.json. Check the files and run tg apply{folder}.")
        } else if moved {
            format!("The audit log target changed. Run tg apply{folder}.")
        } else if out["mode"] == "watch" {
            format!("Watch mode only logs calls. Set mode to enforce in install.yaml and run tg apply{folder}.")
        } else if !policy_ok {
            "No approved policy enforces calls. Check policy status and mode before applying the rules.".to_owned()
        } else if legacy {
            format!("The 0.8.1 hook is installed. Run tg upgrade{config} to preview migration.")
        } else if out["needs_apply"] == true {
            format!("The previous rules still apply. Review the changed sources and run tg apply{folder}.")
        } else {
            "Local hook checks passed. Check the audit log after a harmless call.".to_owned()
        });
        println!("{out}");
        Ok(if installed { 0 } else { 3 })
    }

    fn legacy(&self) -> Result<Install> {
        let args = words(self.handler()?).ok_or("cannot parse old command")?;
        if args.get(1).map(String::as_str) != Some("hook") {
            return Err("expected a managed tg hook".into());
        }
        let flags = crate::hook::legacy_flags();
        let old = match flags.parse(&args[2..]) {
            ParseOutcome::Ok(v) if v.positional.is_empty() => v,
            _ => return Err("unsupported 0.8.1 hook arguments".into()),
        };
        let mut cfg = Install {
            policies: ["policy", "policy-dir"]
                .iter()
                .map(|s| old.get_str(s).to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
            log: old.get_str("audit-log").into(),
            protect_self: old.get_bool("protect-self"),
            protect_paths: old.get_list("protect-path").to_vec(),
            on_allow: "approve".into(),
            ..Install::default()
        };
        cfg.protect_paths.extend(
            old.get_str("protect-paths")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
        );
        if cfg.policies.len() != 1
            || cfg
                .policies
                .iter()
                .chain(&cfg.protect_paths)
                .chain([&cfg.log])
                .any(|p| !p.is_empty() && !Path::new(p).is_absolute())
        {
            return Err("upgrade needs one policy source and absolute paths".into());
        }
        if old.get_bool("unknown-tools-deny") {
            cfg.unknown_tools = "deny".into();
        }
        if !old.get_bool("fail-closed") && old.get_str("fail-closed-tools").is_empty() {
            cfg.on_unreadable = "allow".into();
        }
        if old.get_str("mode") == "shadow" {
            eprintln!("Dropping -mode shadow. It did not disable enforcement rules in 0.8.1.");
        }
        cfg.agents.insert(
            self.agent.name.into(),
            Agent {
                agent_id: old.get_str("agent-id").into(),
            },
        );
        Ok(cfg)
    }

    fn undo(&self, apply: bool) -> Result<i32> {
        let state = self.state.as_ref().ok_or("missing upgrade state")?;
        if state["version"] != 3 {
            // load() selected previous_state if the old command was already restored.
            if apply && self.previous_live {
                let mut changes = Changes::default();
                changes.put(&state_path(&self.path), &encode(state)?)?;
                changes.commit()?;
            }
            println!("already using the old hook");
            return Ok(0);
        }
        let mut old = state["previous_state"].clone();
        let entry = &state["previous_entry"];
        if !old.is_object() || !managed(entry) {
            return Err("no saved 0.8.1 entry".into());
        }
        if self.handler()? != &state["handler"] || self.matcher() != state["matcher"] {
            return Err("the installed hook changed, refusing undo".into());
        }
        let program = words(entry)
            .and_then(|w| w.first().cloned())
            .ok_or("missing old program")?;
        if !executable(Path::new(&program)) {
            return Err(format!("restore the 0.8.1 program at {program} before undo").into());
        }
        let mut proposed = self.config.clone();
        let Entry(i, j) = self.entry.unwrap();
        self.agent.groups(&mut proposed)?[i]["hooks"][j] = entry.clone();
        if !apply {
            return self.plan(
                "upgrade -undo",
                &proposed,
                old["policy_path"].as_str().unwrap_or(""),
                "",
                "",
            );
        }
        let bytes = encode(&proposed)?;
        old["exact_restore_safe"] = json!(
            old["exact_restore_safe"] == true
                && state["exact_restore_safe"] == true
                && state["installed_sha256"] == digest(self.original())
        );
        old["installed_sha256"] = json!(digest(&bytes));
        let mut changes = Changes::default();
        self.update(&mut changes, Some(&bytes), mode(&self.target))?;
        changes.put(&state_path(&self.path), &encode(&old)?)?;
        changes.commit()?;
        println!("restored the 0.8.1 hook");
        Ok(0)
    }
}

/// The log must be intact and end with the policy set `info`, unless the owner chose a new one.
fn check_log(info: &apply::Manifest, path: &Path, chosen: bool) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    use std::io::{BufRead, BufReader, ErrorKind};
    let report = match tg_audit::verify_file(path) {
        Ok(r) => r,
        Err(tg_audit::Error::Io(e)) if e.kind() == ErrorKind::NotFound && !path.try_exists()? => {
            eprintln!(
                "No log at {}. Upgrade will continue without a policy hash comparison.",
                path.display()
            );
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    if !report.intact {
        return Err(format!(
            "{}: record {}: {}. Repair the audit chain before upgrading.",
            path.display(),
            report.first_failure_at,
            report.failure_reason
        )
        .into());
    }
    // A protected-path denial in 0.8.1 records the hash of the empty set.
    let empty = tg_policy::policy_set_hash(&[]);
    let mut last = None;
    for part in tg_audit::rotation_set_oldest_first(path)?.iter().rev() {
        for line in BufReader::new(fs::File::open(part)?).split(b'\n') {
            let line = line?;
            if line.trim_ascii().is_empty() {
                continue;
            }
            let trace = tg_audit::parse_trace_go_json(&line)?;
            if !trace.policy_set_hash.is_empty() && trace.policy_set_hash != empty {
                last = Some(trace);
            }
        }
        if last.is_some() {
            break;
        }
    }
    let Some(trace) = last else {
        eprintln!("No record in {} or its rotations has a nonempty policy set. Upgrade will continue without a hash comparison.",path.display());
        return Ok(());
    };
    if trace.policy_set_hash != info.policy_set_hash {
        if chosen {
            eprintln!(
                "Policy set in the log: {}. New policy set: {}.",
                trace.policy_set_hash, info.policy_set_hash
            );
            return Ok(());
        }
        let mut newer = Vec::new();
        for file in info.sources.keys() {
            if let Ok(time) = file.metadata().and_then(|m| m.modified()) {
                if let Ok(t) = time.duration_since(std::time::UNIX_EPOCH) {
                    if tg_audit::Timestamp::from_unix_utc(t.as_secs() as i64, t.subsec_nanos())?
                        > trace.timestamp
                    {
                        newer.push(text(file)?);
                    }
                }
            }
        }
        return Err(format!(
            "policy_set_hash differs from the last recorded policy set ({} vs {}). Check files newer than {}: {}. To upgrade with a policy that you reviewed, name it with -policy.",
            info.policy_set_hash,
            trace.policy_set_hash,
            trace.timestamp,
            newer.join(", ")
        )
        .into());
    }
    Ok(())
}

impl Profile {
    fn install(&self, opts: &ParsedFlags, upgrade: bool) -> Result<i32> {
        let apply = opts.get_bool("apply");
        let old = self.state.as_ref();
        let prior = old.unwrap_or(&Value::Null);
        if upgrade && old.is_none() {
            return Err("no managed 0.8.1 installation".into());
        }
        let explicit = match opts.get_str("policy") {
            "" => None,
            path => {
                let path = std::path::absolute(path)?;
                if !path.is_file() && !(upgrade && path.is_dir()) {
                    return Err(format!("not a policy file: {}", path.display()).into());
                }
                Some(text(&path)?)
            }
        };
        if upgrade && prior["version"] == 3 {
            if explicit
                .as_ref()
                .is_some_and(|p| prior["policy_path"] != *p)
            {
                return Err(format!(
                    "already upgraded. Change the policies in install.yaml and run tg apply{}.",
                    dir_option(&self.directory("")?)
                )
                .into());
            }
            if self.handler()? != &prior["handler"] || self.matcher() != prior["matcher"] {
                return Err("the installed hook changed, refusing upgrade".into());
            }
            if let Some(line) = matcher_warning(&self.matcher()) {
                eprintln!("{line}");
                return Ok(0);
            }
            return self.status("");
        }
        if !upgrade && old.is_some() && prior["version"] != 3 {
            return Err(format!(
                "run tg upgrade{} to keep the existing policy and log",
                self.config_option()
            )
            .into());
        }
        if old.is_none() && self.entry.is_some() {
            return Err("managed hook has no state file".into());
        }
        if self.agent.disabled(&self.config) {
            return Err("hooks are disabled in the settings file".into());
        }
        let dir = self.directory(opts.get_str("dir"))?;
        let tg = match opts.get_str("tg") {
            "" => std::env::current_exe()?,
            path => std::path::absolute(path)?,
        };
        let hook = if is_hook(&text(&tg)?) {
            tg.clone()
        } else {
            hook_program(&tg)
        };
        for p in [&tg, &hook] {
            if !executable(p) {
                return Err(format!("missing or non-executable program: {}", p.display()).into());
            }
        }
        let block = if self.agent.form == Form::Args {
            match version() {
                Ok(v) if v < (2, 1, 139) && opts.get_str("config").is_empty() => {
                    return Err("Claude Code 2.1.139 or later is required".into())
                }
                Ok(v) => v >= (2, 1, 295),
                Err(e) if opts.get_str("config").is_empty() => return Err(e),
                Err(_) => false,
            }
        } else {
            false
        };
        let install = dir.join("install.yaml");
        let original = read(&install)?;
        if original.is_none() && prior["version"] == 3 {
            return Err("restore the missing install.yaml before replacing installed rules".into());
        }
        let existing = original
            .as_deref()
            .map(|bytes| Install::parse_file(&install, bytes))
            .transpose()?;
        let mut cfg = if upgrade {
            let mut legacy = self.legacy()?;
            if let Some(path) = &explicit {
                legacy.policies = vec![path.clone()];
            }
            if existing.as_ref().is_some_and(|c| c != &legacy) {
                return Err(format!(
                    "{} already has different settings. Name its policy with -policy or move the file away.",
                    install.display()
                )
                .into());
            }
            legacy
        } else {
            existing.clone().unwrap_or_default()
        };
        let name = self.agent.name;
        cfg.agents.entry(name.into()).or_insert_with(|| Agent {
            agent_id: format!("tool-guard-{name}"),
        });
        if let Some(path) = &explicit {
            cfg.policies = vec![path.clone()];
        }
        if cfg.policies.is_empty() {
            cfg.policies.push(BASELINE.into());
        }
        let backup = self.backup()?;
        if !upgrade && cfg.protect_self {
            let mut extra = Vec::new();
            if backup != backup_path(&self.path) {
                extra.push(text(&backup)?);
            }
            if home().is_none_or(|h| h.join(self.agent.file) != self.path) {
                extra.extend(self.agent.protected_files(&self.path)?);
            }
            if !opts.get_str("tg").is_empty() {
                extra.extend([text(&tg)?, text(&hook)?]);
            }
            for p in extra {
                if !cfg.protect_paths.contains(&p) {
                    cfg.protect_paths.push(p);
                }
            }
        }
        let policy = dir.join(&cfg.policies[0]);
        let generate =
            !upgrade && existing.is_none() && explicit.is_none() && !policy.try_exists()?;
        let yaml = match (&existing, &original) {
            (Some(old), Some(raw)) if old == &cfg => raw.clone(),
            (Some(old), Some(raw)) => cfg.patch(&dir, old, raw, name)?,
            _ => cfg.yaml()?,
        };
        // A refused YAML insertion must not even create an agent settings folder.
        let _config_lock = (apply && !upgrade)
            .then(|| lock(&suffix(&self.path, ".tool-guard.lock")))
            .transpose()?;
        let _lock = apply
            .then(|| lock(&dir.join(".install.lock")))
            .transpose()?;
        if apply && !upgrade {
            let current = Self::load(self.agent, self.path.clone())?;
            if current.state != self.state
                || current.target != self.target
                || current.raw != self.raw
            {
                return Err("agent settings changed during installation".into());
            }
        }
        let prepared = apply::prepare(&dir, &cfg, &yaml, generate.then_some((&policy, STARTER)))?;
        if upgrade {
            check_log(&prepared.info, Path::new(&prepared.log), explicit.is_some())?;
        }
        let rules = text(&dir.join("active.tgp"))?;
        let args = vec!["-rules".into(), rules.clone(), "-agent".into(), name.into()];
        let mut handler = self.agent.handler(&text(&hook)?, &args, block)?;
        if let Ok(existing) = self.handler() {
            for (key, value) in existing.as_object().unwrap() {
                if !matches!(
                    key.as_str(),
                    "command" | "commandWindows" | "args" | "timeout" | "type" | "onFailure" | "if"
                ) {
                    handler[key] = value.clone();
                }
            }
        }
        if handler["async"] == true || handler["asyncRewake"] == true {
            return Err("a guard hook must run synchronously".into());
        }
        let mut proposed = self.config.clone();
        let groups = self.agent.groups(&mut proposed)?;
        // The old installer registered wrappers around guard-hook.sh. Leave them intact.
        let wrappers = [
            "guard-hook.sh",
            "claude-code-hook.sh",
            "codex-hook.sh",
            "antigravity-cli-hook.sh",
        ];
        let mut commands = groups
            .iter()
            .flat_map(|g| g["hooks"].as_array().into_iter().flatten())
            .filter_map(words)
            .flatten();
        if !upgrade
            && commands.any(|word| wrappers.contains(&word.rsplit(['/', '\\']).next().unwrap()))
        {
            eprintln!("Found an old guard-hook.sh entry or wrapper in {}. Remove it after checking the new hook's audit log.", self.path.display());
        }
        let matcher = if upgrade || prior["previous_entry"].is_object() {
            self.matcher()
        } else {
            json!("")
        };
        if let Some(line) = matcher_warning(&matcher) {
            eprintln!("{line}");
        }
        match self.entry {
            Some(Entry(i, j)) if self.matcher() == matcher => {
                groups[i]["hooks"][j] = handler.clone()
            }
            other => {
                if let Some(entry) = other {
                    remove(groups, entry);
                }
                groups.push(json!({"matcher":matcher,"hooks":[handler]}));
            }
        }
        if !self.agent.notice.is_empty() {
            eprintln!("{}", self.agent.notice);
        }
        if !apply {
            return self.plan(
                if upgrade { "upgrade" } else { "protect" },
                &proposed,
                &text(&policy)?,
                &rules,
                &cfg.mode,
            );
        }

        let mut changes = Changes::default();
        let same = proposed == self.config;
        let bytes = if same {
            self.original().to_vec()
        } else {
            encode(&proposed)?
        };
        let audit = &prepared.log;
        let mut state = prior.clone();
        if old.is_none() {
            state = json!({"original_existed":self.raw.is_some(),"original_mode":mode(&self.target),"exact_restore_safe":true});
            if let Some(raw) = &self.raw {
                if read(&backup)?.is_some_and(|b| &b != raw) {
                    return Err(format!("existing backup differs: {}", backup.display()).into());
                }
                changes.put(&backup, raw)?;
                state["backup_sha256"] = json!(digest(raw));
            }
        } else {
            let current = digest(self.original());
            let interrupted = self.entry.is_none()
                && (self.raw.is_none() && prior["original_existed"] == false
                    || prior["backup_sha256"] == digest(self.original()));
            state["exact_restore_safe"] = json!(
                prior["exact_restore_safe"] == true
                    && (prior["installed_sha256"] == current
                        || prior["before_install_sha256"] == current
                        || interrupted)
            );
            if !same {
                state["before_install_sha256"] = json!(current);
            }
        }
        if upgrade {
            state["undo_sha256"] = json!(digest(&encode(&self.config)?));
            state["previous_entry"] = self.handler()?.clone();
            state["previous_state"] = prior.clone();
        } else if old.is_none() {
            state["previous_entry"] = Value::Null;
        }
        let fields = json!({"version":3,"target":name,"config_path":self.path,"policy_path":policy,"audit_path":audit,
            "backup_path":backup,"command":hook,"args":args,"handler":handler,"matcher":matcher,
            "installed_sha256":digest(&bytes),"rules_path":rules,"install_dir":dir});
        state
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        if read(&install)? != original || (generate && policy.try_exists()?) {
            return Err("installation sources changed during preparation".into());
        }
        if generate {
            changes.put(&policy, STARTER.as_bytes())?;
        }
        changes.put(&install, &yaml)?;
        prepared.stage(&dir, &mut changes)?;
        changes.put(&state_path(&self.path), &encode(&state)?)?;
        self.update(&mut changes, Some(&bytes), mode(&self.target))?;
        changes.commit()?;
        println!(
            "Registered the {name} hook in {}. Restart the agent and run tg status {name}{}.\nPolicy file  {}\nAudit log    {audit}\nRules file   {rules}\nMode         {}",
            self.path.display(),
            self.config_option(),
            policy.display(),
            cfg.mode
        );
        Ok(0)
    }
}

pub fn run(verb: &'static str, args: &[String]) -> i32 {
    let (name, rest) = match args.split_first() {
        Some((first, more)) if !first.starts_with('-') => (first.to_lowercase(), more),
        _ if matches!(verb, "status" | "upgrade") => ("claude".to_owned(), args),
        _ if matches!(args, [arg] if arg == "-h" || arg == "--help") => ("claude".to_owned(), args),
        _ => {
            eprintln!("usage: tg {verb} claude|codex|antigravity [flags]");
            return 2;
        }
    };
    let spec = match agent(&name) {
        Ok(s) if verb != "upgrade" || name == "claude" => s,
        _ => {
            eprintln!("{verb}: unsupported agent {name:?}");
            return 2;
        }
    };
    let mut flags = FlagSet::new(verb).string("config", "", "agent settings file");
    if verb != "status" {
        flags = flags.bool("apply", false, "write the proposed changes");
    }
    if matches!(verb, "protect" | "status") {
        flags = flags.string("dir", "", "installation folder");
    }
    if verb == "protect" {
        flags = flags.string("tg", "", "path to tg beside tg-hook").string(
            "policy",
            "",
            "existing policy file",
        );
    }
    if verb == "upgrade" {
        flags = flags.bool("undo", false, "restore the 0.8.1 hook").string(
            "policy",
            "",
            "reviewed policy file or folder that replaces the old one",
        );
    }
    apply::command(verb, flags, rest, |opts| {
        let path = spec.config(opts.get_str("config"))?;
        let apply = opts.get_bool("apply");
        let _lock = (apply && verb != "protect")
            .then(|| lock(&suffix(&path, ".tool-guard.lock")))
            .transpose()?;
        let profile = Profile::load(spec, path);
        if verb == "status" {
            return profile.and_then(|p| p.status(opts.get_str("dir"))).or_else(|e| {
                let message = format!("Cannot check the hook: {e}. Check the agent settings and protection state.");
                println!("{}", json!({"target": name, "protected": false, "message": message}));
                Ok(3)
            });
        }
        let profile = profile?;
        match verb {
            "unprotect" => profile.unprotect(apply),
            "upgrade" if opts.get_bool("undo") && opts.get_str("policy").is_empty() => {
                profile.undo(apply)
            }
            "upgrade" if opts.get_bool("undo") => Err("use -undo without -policy".into()),
            _ => profile.install(&opts, verb == "upgrade"),
        }
    })
}
