//! Keep the author's condition tree for hashing. Expand only a working copy.
use crate::compile::is_absolute_path;
use crate::domain::*;
use crate::pattern::{regex_escape, short, validate_go_regex};
use crate::yaml_load::decode_fields;
use crate::yaml_v3::YamlVal;
use crate::Error;
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

const MAX_TEXT: usize = 256 * 1024;
const MAX_DEPTH: usize = 16;

// Test calls must retain whole numbers, including those above 2^53.
fn json(raw: &YamlVal) -> Json {
    match raw {
        YamlVal::Null => Json::Null,
        YamlVal::Bool(v) => (*v).into(),
        YamlVal::Int(v) => (*v).into(),
        YamlVal::Uint(v) => (*v).into(),
        YamlVal::Float(v) => (*v).into(),
        YamlVal::String(s) | YamlVal::Timestamp { json: s, .. } => s.clone().into(),
        YamlVal::Map(m) => Json::Object(m.iter().map(|(k, v)| (k.clone(), json(v))).collect()),
        YamlVal::Seq(items) => Json::Array(items.iter().map(json).collect()),
    }
}

fn decode<T: serde::de::DeserializeOwned>(raw: &YamlVal, key: &str) -> Result<T, Error> {
    serde_json::from_value(json(raw))
        .map_err(|e| Error::new(format!("check {key}: {}", short(&e.to_string()))))
}

pub fn definitions<T: serde::de::DeserializeOwned>(
    raw: &YamlVal,
    key: &str,
) -> Result<BTreeMap<String, T>, Error> {
    let mut map = BTreeMap::new();
    decode_fields(raw, key, |name, v, path| {
        map.insert(name.to_owned(), decode(v, path)?);
        Ok(true)
    })?;
    Ok(map)
}

pub fn tests(raw: &YamlVal) -> Result<Vec<PolicyTest>, Error> {
    let YamlVal::Seq(cases) = raw else {
        return Err("write tests as a list of calls".into());
    };
    let mut tests = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let ctx = format!("tests[{i}]");
        let mut t = PolicyTest::default();
        decode_fields(case, &ctx, |k, v, path| {
            match k {
                "call" => t.call = json(v),
                "name" => t.name = decode(v, path)?,
                "rule" => t.rule = decode(v, path)?,
                "agent" => {
                    t.agent = decode(v, path)?;
                    if !matches!(
                        t.agent.as_str(),
                        "claude" | "codex" | "antigravity" | "compat" | "envelope"
                    ) {
                        return Err(format!(
                            "{ctx}: choose a known hook agent or omit agent for an envelope"
                        )
                        .into());
                    }
                }
                "expect" => t.expect = decode(v, path)?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        if !matches!(t.expect.as_str(), "allow" | "flag" | "ask" | "deny") {
            return Err(
                Error::new(format!("{ctx}: set expect to allow, flag, ask or deny"))
                    .key(format!("{ctx}.expect")),
            );
        }
        if !t.call.is_object() && !(t.call.is_string() && t.agent.is_empty()) {
            return Err(Error::new(format!(
                "{ctx}: use a call object, or a shell text without agent"
            ))
            .key(format!("{ctx}.call")));
        }
        tests.push(t);
    }
    Ok(tests)
}

pub fn plugin(raw: &YamlVal, ctx: &str) -> Result<Plugin, Error> {
    let mut p = Plugin::default();
    decode_fields(raw, ctx, |k, v, path| {
        match k {
            "name" => p.name = decode(v, path)?,
            "fields" => p.fields = decode(v, path)?,
            "settings" => p.settings = decode(v, path)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    if p.name.trim().is_empty() || p.name.contains(['/', '\\', '\0']) {
        return Err(Error::new(format!("{ctx}: supply a plug-in name")).key(format!("{ctx}.name")));
    }
    let mut seen = BTreeSet::new();
    if p.fields.is_empty()
        || p.fields
            .iter()
            .any(|s| s.trim().is_empty() || !seen.insert(s))
    {
        return Err(Error::new(format!(
            "{ctx}: supply one or more distinct nonempty field names"
        ))
        .key(format!("{ctx}.fields")));
    }
    Ok(p)
}

fn check_name(s: &str) -> Result<(), Error> {
    if !s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(format!("rename {} to match [a-z][a-z0-9_]*", short(s)).into());
    }
    Ok(())
}

fn append(out: &mut String, text: &str) -> Result<(), Error> {
    if text.len() > MAX_TEXT - out.len() {
        return Err("shorten the expanded pattern to at most 256 KiB".into());
    }
    out.push_str(text);
    Ok(())
}

struct Expansion<'a> {
    policy: &'a Policy,
    used: BTreeSet<String>,
    stack: Vec<String>,
}
impl Expansion<'_> {
    fn named(&mut self, name: &str, out: &mut String) -> Result<(), Error> {
        if self.stack.iter().any(|s| s == name) {
            return Err(format!("remove the circular reference to {name:?}").into());
        }
        if self.stack.len() >= MAX_DEPTH {
            return Err(format!("reduce the reference depth at {name:?} to 16 or less").into());
        }
        self.used.insert(name.to_owned());
        append(out, "(?:")?;
        if let Some(words) = self.policy.lists.get(name) {
            for (i, word) in words.iter().enumerate() {
                if i > 0 {
                    append(out, "|")?
                }
                if word.len() > MAX_TEXT {
                    return Err(format!("shorten the word in {name:?} to fit 256 KiB").into());
                }
                append(out, &regex_escape(word))?;
            }
        } else if let Some(pattern) = self.policy.patterns.get(name) {
            self.stack.push(name.to_owned());
            self.expand(pattern, out)
                .map_err(|e| e.key(format!("patterns.{name}")))?;
            self.stack.pop();
        } else {
            return Err(format!("define {} in lists or patterns", short(name)).into());
        }
        append(out, ")")
    }

    fn expand(&mut self, text: &str, out: &mut String) -> Result<(), Error> {
        scan_pattern(text, |literal, name| {
            append(out, literal)?;
            if let Some(name) = name {
                self.named(name, out)?
            }
            Ok(())
        })
    }

    fn condition(&mut self, c: &mut Condition, depth: usize) -> Result<(), Error> {
        if depth > 64 {
            return Err(Error::new("reduce condition depth to 64 or less").key(&c.source_key));
        }
        if c.field == "call.writes"
            && !matches!(c.operator.as_str(), "inside" | "outside" | "exists")
        {
            return Err(c.at(
                "operator",
                "use inside, outside or exists with call.writes".into(),
            ));
        }
        let at_value = |e: Error| e.key(format!("{}.value", c.source_key));
        match (c.operator.as_str(), &mut c.value) {
            ("regex", Some(Value::String(pattern))) => {
                let mut out = String::new();
                self.expand(pattern, &mut out).map_err(at_value)?;
                *pattern = out;
            }
            ("in" | "not_in", Some(Value::String(text))) => {
                let name = text
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .ok_or_else(|| at_value("use a list or a single ${name} reference".into()))?;
                let words =
                    self.policy.lists.get(name).ok_or_else(|| {
                        at_value(format!("define {} in lists", short(name)).into())
                    })?;
                self.used.insert(name.to_owned());
                c.value = Some(Value::Array(
                    words.iter().cloned().map(Value::String).collect(),
                ));
            }
            _ => {}
        }
        for child in c
            .and
            .iter_mut()
            .chain(&mut c.or)
            .chain(c.not.as_deref_mut())
        {
            self.condition(child, depth + 1)?;
        }
        Ok(())
    }
}

// Only $\{ escapes a reference. Regex escaping affects brackets and quotes,
// but never hides a dollar sign from the policy language.
pub(crate) fn scan_pattern(
    mut text: &str,
    mut emit: impl FnMut(&str, Option<&str>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut rest = text;
    let (mut class, mut first, mut quote) = (false, false, false);
    while let Some(ch) = rest.chars().next() {
        let after = &rest[ch.len_utf8()..];
        if let Some(tail) = rest.strip_prefix("${") {
            let (name, tail) = tail.split_once('}').ok_or("close the reference with }")?;
            if class {
                return Err("do not place ${name} inside a character class [...]".into());
            }
            if quote {
                return Err(r"do not place ${name} between \Q and \E".into());
            }
            emit(&text[..text.len() - rest.len()], Some(name))?;
            text = tail;
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix(r"$\{") {
            // Between \Q and \E nothing is escaped, and `\$\{` has a backslash of its own.
            let before = &text[..text.len() - rest.len()];
            let own = (before.len() - before.trim_end_matches('\\').len()) % 2;
            emit(before, None)?;
            emit(if quote { "${" } else { &r"\$\{"[own..] }, None)?;
            text = tail;
            rest = tail;
            first = false;
            continue;
        }
        rest = after;
        if quote {
            if ch == '\\' && after.starts_with('E') {
                quote = false;
                rest = &after[1..]
            }
        } else if ch == '\\' {
            quote = !class && after.starts_with('Q');
            if let Some(c) = after.chars().next().filter(|&c| c != '$') {
                rest = &after[c.len_utf8()..]
            }
            first = false;
        } else if class {
            if ch == ']' && !first {
                class = false
            }
            if ch == '[' && after.starts_with(':') {
                if let Some((name, tail)) = after[1..].split_once(":]") {
                    if !name.contains('$') {
                        rest = tail
                    }
                }
            }
            first = false;
        } else if ch == '[' {
            rest = after.strip_prefix('^').unwrap_or(after);
            class = true;
            first = true;
        }
    }
    emit(text, None)
}

pub fn prepare(p: &Policy) -> Result<(Policy, BTreeSet<String>), Error> {
    let mut x = Expansion {
        policy: p,
        used: BTreeSet::new(),
        stack: vec![],
    };
    for (name, words) in &p.lists {
        check_name(name).map_err(|e| e.key(format!("lists.{name}")))?;
        if p.patterns.contains_key(name) {
            return Err(
                Error::new(format!("give list and pattern {name:?} different names"))
                    .key(format!("patterns.{name}")),
            );
        }
        if words.is_empty()
            || words
                .iter()
                .any(|s| s.is_empty() || s.contains(['\r', '\n', '\u{85}', '\u{2028}', '\u{2029}']))
        {
            return Err(Error::new(format!(
                "give list {name:?} nonempty words without line breaks"
            ))
            .key(format!("lists.{name}")));
        }
    }
    for name in p.patterns.keys() {
        check_name(name).map_err(|e| e.key(format!("patterns.{name}")))?;
    }
    let mut copy = p.clone();
    for rule in &mut copy.rules {
        x.condition(&mut rule.conditions, 0)
            .map_err(|e| e.at(format!("rule {:?}", rule.rule_id)))?;
    }
    // Check even dormant definitions without counting them as used.
    let used = std::mem::take(&mut x.used);
    for name in p.lists.keys().chain(p.patterns.keys()) {
        let mut text = String::new();
        x.named(name, &mut text).map_err(|e| {
            e.at(format!("definition {name:?}"))
                .key(format!("lists.{name}"))
        })?;
        if p.patterns.contains_key(name) {
            validate_go_regex(&text).map_err(|e| {
                e.at(format!("fix pattern {name:?}"))
                    .key(format!("patterns.{name}"))
            })?;
        }
    }
    Ok((copy, used))
}

/// The folders of an `inside` or `outside` condition. A leading `~` is the home folder.
pub fn folders(c: &Condition, home: &str, windows: bool) -> Result<Vec<String>, Error> {
    let Some(Value::Array(paths)) = &c.value else {
        return Err("supply a list of absolute folders".into());
    };
    if paths.is_empty() {
        return Err("supply at least one absolute folder".into());
    }
    let separator = |ch: char| ch == '/' || (windows && ch == '\\');
    paths
        .iter()
        .map(|v| {
            let Value::String(s) = v else {
                return Err(Error::new("write each folder as text"));
            };
            let path = match s.strip_prefix('~') {
                Some(tail) if tail.is_empty() || tail.starts_with('/') => {
                    if home.is_empty() {
                        return Err("replace ~/ with an absolute folder, no home is set".into());
                    }
                    format!("{}{tail}", home.trim_end_matches(separator))
                }
                _ => s.clone(),
            };
            if !is_absolute_path(&path, windows) || path.contains(['\0', '\r', '\n']) {
                return Err(
                    format!("replace {} with an absolute folder or ~/ path", short(s)).into(),
                );
            }
            if path.split(separator).filter(|p| *p == "**").count() > 2 {
                return Err(format!("use at most two ** components in {}", short(s)).into());
            }
            Ok(path)
        })
        .collect()
}
