//! Build and verify an installation before publishing any part of it.
use crate::flags::{FlagSet, ParseOutcome, ParsedFlags};
use crate::install::*;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tg_policy::{Effect, Policy};

#[derive(Debug)]
struct FailedTest(String);
impl std::fmt::Display for FailedTest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for FailedTest {}

pub fn command(
    verb: &str,
    flags: FlagSet,
    args: &[String],
    run: impl FnOnce(ParsedFlags) -> Result<i32>,
) -> i32 {
    let opts = match flags.parse(args) {
        ParseOutcome::Ok(v) if v.positional.is_empty() => v,
        ParseOutcome::Help => {
            print!("{}", flags.usage_text());
            return 0;
        }
        _ => {
            eprint!("{}", flags.usage_text());
            return 2;
        }
    };
    match run(opts) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{verb}: {e}");
            if e.is::<FailedTest>() {
                3
            } else {
                1
            }
        }
    }
}

pub fn run(verb: &'static str, args: &[String]) -> i32 {
    let mut flags = FlagSet::new(verb).string("dir", "", "installation folder");
    if verb == "apply" {
        flags = flags.bool("dry-run", false, "check and show changes without writing");
    }
    command(verb, flags, args, |opts| {
        let dir = root(opts.get_str("dir"))?;
        let dry = opts.get_bool("dry-run");
        let _lock = (!dry)
            .then(|| lock(&dir.join(".install.lock")))
            .transpose()?;
        let mut changes = Changes::default();
        if verb == "rollback" {
            rollback(&dir, &mut changes)?;
        } else {
            let file = dir.join("install.yaml");
            let yaml = read(&file)?.ok_or_else(|| {
                format!(
                    "{} is missing. Run tg protect AGENT{} to preview installation, with claude, codex or antigravity as AGENT.",
                    file.display(),
                    dir_option(&dir)
                )
            })?;
            let cfg = Install::parse_file(&file, &yaml)?;
            let new = prepare(&dir, &cfg, &yaml, None)?;
            let old = active_manifest(&dir)?;
            if old.is_none() && dir.join("active.json").try_exists()? {
                eprintln!("active.json is damaged. This command replaces it and keeps the previous rules.");
            }
            new.info.diff(old.as_ref())?;
            if !dry {
                new.stage(&dir, &mut changes)?;
            }
        }
        changes.commit()?;
        if verb == "rollback" {
            for name in [SWAP_META, SWAP_RULES] {
                let path = dir.join(name);
                if let Err(e) = fs::remove_file(&path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        eprintln!("cannot remove {}: {e}", path.display());
                    }
                }
            }
        }
        let message = match (verb, dry) {
            ("rollback", _) => {
                "Restored the previous rules and left the source files unchanged.".to_owned()
            }
            (_, true) => format!(
                "Preview complete. Run tg apply{} to use these rules.",
                dir_option(&dir)
            ),
            _ => format!(
                "The checked rules are active. Run tg status AGENT{} to check a hook, with claude, codex or antigravity as AGENT.",
                dir_option(&dir)
            ),
        };
        // A closed reader cannot undo an already committed change.
        writeln!(io::stdout(), "{message}")?;
        Ok(0)
    })
}

#[derive(Serialize, Deserialize, PartialEq)]
struct RuleInfo {
    rule_id: String,
    effect: String,
    sha256: String,
}

#[derive(Serialize, Deserialize, PartialEq)]
struct PolicyInfo {
    policy_id: String,
    version: i64,
    mode: String,
    sha256: String,
    rules: Vec<RuleInfo>,
}

fn describe(policy: &Policy) -> Result<PolicyInfo> {
    // Keep exactly the canonical key order and escaping used by policy_set_hash.
    #[derive(Deserialize)]
    struct Canonical<'a> {
        #[serde(borrow)]
        rules: Option<Vec<&'a RawValue>>,
    }
    let json = tg_policy::hash::marshal_policy_go_json(policy);
    let raw: Canonical = serde_json::from_str(&json)?;
    let rules = policy
        .rules
        .iter()
        .zip(raw.rules.unwrap_or_default())
        .map(|(r, v)| RuleInfo {
            rule_id: r.rule_id.clone(),
            effect: r.effect.clone(),
            sha256: digest(v.get().as_bytes()),
        })
        .collect();
    Ok(PolicyInfo {
        policy_id: policy.policy_id.clone(),
        version: policy.version,
        mode: policy.mode.as_str().into(),
        sha256: digest(json.as_bytes()),
        rules,
    })
}

#[derive(Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    time: String,
    pub policy_set_hash: String,
    pub sources: BTreeMap<PathBuf, String>,
    policies: Vec<PolicyInfo>,
    pub settings: Install,
    rules_sha256: String,
}

pub fn manifest(dir: &Path) -> Result<Option<Manifest>> {
    read_json(&dir.join("active.json"))
}

/// A damaged active.json counts as missing, so that apply and rollback can replace it.
fn active_manifest(dir: &Path) -> Result<Option<Manifest>> {
    let bytes = read(&dir.join("active.json"))?;
    Ok(bytes.and_then(|b| serde_json::from_slice(&b).ok()))
}

fn policy_files(dir: &Path, cfg: &Install) -> Result<Vec<PathBuf>> {
    let mut files = vec![];
    for source in &cfg.policies {
        let path = dir.join(source);
        if path.is_dir() {
            let start = files.len();
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if (name.ends_with(".yaml") || name.ends_with(".yml"))
                    && !entry.file_type()?.is_dir()
                {
                    files.push(entry.path());
                }
            }
            if files.len() == start {
                return Err(format!("no policies in {}", path.display()).into());
            }
            files[start..].sort();
        } else {
            files.push(path);
        }
    }
    Ok(files)
}

fn show_changes(out: &mut impl Write, changes: impl Iterator<Item = String>) -> io::Result<()> {
    let mut count = 0;
    for line in changes {
        if count < 10 {
            writeln!(out, "{line}")?;
        }
        count += 1;
    }
    if count > 10 {
        writeln!(out, "and {} more", count - 10)?;
    }
    Ok(())
}

fn rule_changes(
    out: &mut impl Write,
    id: &str,
    old: &[RuleInfo],
    new: &[RuleInfo],
) -> io::Result<()> {
    let removed = old
        .iter()
        .filter(|r| !new.iter().any(|n| n.rule_id == r.rule_id))
        .map(|r| format!("removed rule {id}/{}", r.rule_id));
    let changed = new.iter().filter_map(|r| {
        let rank = |s: &str| Effect::parse(s).map(Effect::code);
        let change = match old.iter().find(|o| o.rule_id == r.rule_id) {
            None => "added",
            Some(o) if o == r => return None,
            Some(o) if rank(&o.effect) < rank(&r.effect) => "stronger",
            Some(o) if rank(&o.effect) > rank(&r.effect) => "weaker",
            _ => "changed",
        };
        Some(format!("{change} rule {id}/{} ({})", r.rule_id, r.effect))
    });
    show_changes(out, removed.chain(changed))
}

fn setting_changes(out: &mut impl Write, key: &str, old: &Value, new: &Value) -> io::Result<()> {
    if old == new {
        return Ok(());
    }
    if old.is_array() || new.is_array() {
        let items = |v: &Value| {
            v.as_array()
                .into_iter()
                .flatten()
                .map(Value::to_string)
                .collect::<BTreeSet<_>>()
        };
        let (a, b) = (items(old), items(new));
        let removed = a
            .difference(&b)
            .map(|item| format!("setting {key}: removed {item}"));
        let added = b
            .difference(&a)
            .map(|item| format!("setting {key}: added {item}"));
        return show_changes(out, removed.chain(added));
    }
    if new.is_object() && old.is_object() {
        let keys = [old, new]
            .into_iter()
            .flat_map(|v| v.as_object().unwrap().keys())
            .collect::<BTreeSet<_>>();
        for name in keys {
            setting_changes(out, &format!("{key}.{name}"), &old[name], &new[name])?;
        }
    } else {
        writeln!(out, "setting {key}: {old} -> {new}")?;
    }
    Ok(())
}

impl Manifest {
    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.rules_sha256 == digest(bytes)
    }

    pub fn current(&self, dir: &Path) -> bool {
        policy_files(dir, &self.settings)
            .is_ok_and(|paths| paths.iter().all(|p| self.sources.contains_key(p)))
            && self
                .sources
                .iter()
                .all(|(p, hash)| fs::read(p).is_ok_and(|b| &digest(&b) == hash))
    }

    fn diff(&self, old: Option<&Self>) -> io::Result<()> {
        let mut out = io::stdout().lock();
        let previous = old.map_or(&[][..], |m| m.policies.as_slice());
        for p in previous {
            if !self.policies.iter().any(|n| n.policy_id == p.policy_id) {
                writeln!(out, "removed policy {}", p.policy_id)?;
                rule_changes(&mut out, &p.policy_id, &p.rules, &[])?;
            }
        }
        for p in &self.policies {
            let id = &p.policy_id;
            let prior = previous
                .iter()
                .find(|o| o.policy_id == *id && o.version == p.version)
                .or_else(|| previous.iter().find(|o| o.policy_id == *id));
            if let Some(o) = prior {
                if o == p {
                    continue;
                }
                let change = match (o.mode.as_str(), p.mode.as_str()) {
                    ("shadow", "enforcement") => "stronger",
                    ("enforcement", "shadow") => "weaker",
                    _ => "changed",
                };
                writeln!(out, "{change} policy {id} v{} -> v{}", o.version, p.version)?;
            } else {
                writeln!(out, "added policy {id} v{}", p.version)?;
            }
            rule_changes(
                &mut out,
                id,
                prior.map_or(&[], |o| o.rules.as_slice()),
                &p.rules,
            )?;
        }
        let before = serde_json::json!(old.map(|o| &o.settings));
        let after = serde_json::json!(self.settings);
        for (k, v) in after.as_object().unwrap() {
            setting_changes(&mut out, k, &before[k], v)?;
        }
        if let Some(o) = old {
            if o.sources != self.sources {
                writeln!(out, "source files changed")?;
            } else if o.rules_sha256 == self.rules_sha256 {
                writeln!(out, "no changes")?;
            } else {
                writeln!(out, "prepared rules changed")?;
            }
        }
        Ok(())
    }
}

pub struct Prepared {
    pub info: Manifest,
    pub log: String,
    bytes: Vec<u8>,
}

pub fn prepare(
    dir: &Path,
    cfg: &Install,
    yaml: &[u8],
    starter: Option<(&Path, &str)>,
) -> Result<Prepared> {
    let files = policy_files(dir, cfg)?;
    let mut sources = BTreeMap::from([(dir.join("install.yaml"), digest(yaml))]);
    let mut policies = vec![];
    for file in &files {
        let (source, generated) = match starter {
            Some((p, data)) if p == file => (data.to_owned(), true),
            _ => (
                fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?,
                false,
            ),
        };
        let (policy, tests) = crate::test::check(file, &source)?;
        if !tests.is_empty() {
            if let Some(test) = tests.into_iter().find(|test| !test.ok) {
                return Err(Box::new(FailedTest(test.message)));
            }
            if !generated && fs::read(file)? != source.as_bytes() {
                return Err(format!("{} changed during tests", file.display()).into());
            }
        }
        sources.insert(file.clone(), digest(source.as_bytes()));
        policies.push(policy);
    }
    tg_policy::validate_policy_set(&policies)?;
    let (settings, protection) = cfg.settings(dir, &files)?;
    for plugin in &settings.plugins {
        sources.insert(PathBuf::from(&plugin.path), plugin.sha256.clone());
    }
    let system = tg_policy::system_policies(&protection, &policies)?;
    let bytes = tg_policy::compile(&policies, &system, &settings, false)?;
    // Read the resolution chosen by the compiler, including bundled programs.
    use tg_policy::format::{ParsedFile, PLUGIN_WORDS, TG_S_PLUGINS};
    let view = ParsedFile::open(&bytes)?;
    for i in 0..view.sections[TG_S_PLUGINS].count {
        let field = |n| view.check_text(view.text_ref(TG_S_PLUGINS, i, PLUGIN_WORDS, n), "plug-in");
        sources.insert(PathBuf::from(field(2)?), field(4)?.to_owned());
    }
    tg_engine::Engine::open(bytes.clone())?;
    let info = Manifest {
        time: tg_audit::Timestamp::now_utc().format_rfc3339_utc(),
        policy_set_hash: tg_policy::policy_set_hash(&policies),
        sources,
        policies: policies.iter().map(describe).collect::<Result<_>>()?,
        settings: cfg.clone(),
        rules_sha256: digest(&bytes),
    };
    Ok(Prepared {
        info,
        bytes,
        log: settings.log_path,
    })
}

impl Prepared {
    pub fn stage(&self, dir: &Path, changes: &mut Changes) -> Result<()> {
        if dir.join(SWAP_META).try_exists()? {
            return Err(format!(
                "interrupted rollback, run tg rollback{} again before applying changes",
                dir_option(dir)
            )
            .into());
        }
        let log = &self.log;
        if !log.is_empty() {
            let p = Path::new(log);
            mkdir(p.parent().ok_or("missing log folder")?)?;
            if p.exists() && !p.is_file() {
                return Err(format!("invalid log path {log}").into());
            }
        }
        let active = dir.join("active.tgp");
        if let Some(old) = read(&active)? {
            if let Some(meta) = active_manifest(dir)? {
                if meta.matches(&old) {
                    if self.bytes == old && meta.sources == self.info.sources {
                        return Ok(());
                    }
                    changes.put(&dir.join("previous.tgp"), &old)?;
                    changes.put(
                        &dir.join("previous.json"),
                        &fs::read(dir.join("active.json"))?,
                    )?;
                }
            }
        }
        changes.put(
            &dir.join("active.json"),
            &serde_json::to_vec_pretty(&self.info)?,
        )?;
        changes.put(&active, &self.bytes)
    }
}

// Keep the rollback destination until active.tgp has been replaced. The
// active bytes identify whether an interrupted exchange needs to be retried.
const SWAP_RULES: &str = ".tool-guard-rollback.tgp";
const SWAP_META: &str = ".tool-guard-rollback.json";

fn rollback(dir: &Path, changes: &mut Changes) -> Result<()> {
    let load = |name: &str| {
        let path = dir.join(name);
        fs::read(&path).map_err(|e| {
            format!(
                "{}: {e}. Check that a previous installation exists.",
                path.display()
            )
        })
    };
    let current = read(&dir.join("active.tgp"))?.unwrap_or_default();
    let active = active_manifest(dir)?;
    let saved = read(&dir.join(SWAP_META))?;
    let pending = saved
        .as_deref()
        .map(serde_json::from_slice::<(Manifest, Manifest)>)
        .transpose()?;
    let (old, new, previous) = match pending {
        Some((_, new)) if new.matches(&current) && active.as_ref() == Some(&new) => {
            writeln!(io::stdout(), "rollback already applied")?;
            return Ok(());
        }
        Some((old, new)) => {
            let previous = load(SWAP_RULES)?;
            (old, new, previous)
        }
        _ => {
            let new: Manifest = serde_json::from_slice(&load("previous.json")?)?;
            // Without a readable manifest the active rules are not kept.
            let old = match active {
                Some(old) => old,
                None => serde_json::from_slice(&load("previous.json")?)?,
            };
            let previous = load("previous.tgp")?;
            changes.put(&dir.join(SWAP_RULES), &previous)?;
            changes.put(&dir.join(SWAP_META), &serde_json::to_vec(&(&old, &new))?)?;
            (old, new, previous)
        }
    };
    if !new.matches(&previous) {
        return Err("previous rules do not match their manifest".into());
    }
    check_rules(previous.clone())?;
    new.diff(Some(&old))?;
    if old.matches(&current) && check_rules(current.clone()).is_ok() {
        changes.put(&dir.join("previous.tgp"), &current)?;
        changes.put(
            &dir.join("previous.json"),
            &serde_json::to_vec_pretty(&old)?,
        )?;
    } else {
        eprintln!(
            "The active rules or active.json are missing or damaged. Keeping the previous pair for recovery."
        );
    }
    changes.put(&dir.join("active.json"), &serde_json::to_vec_pretty(&new)?)?;
    changes.put(&dir.join("active.tgp"), &previous)
}
