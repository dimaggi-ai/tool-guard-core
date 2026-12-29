//! Policy file loader and validator.
//!
//! Uses the scalar and key rules in yaml_v3,
//! followed by exact Go json.Marshal -> json.Decoder typing rules.

use crate::domain::*;
use crate::hash::write_go_json_float;
use crate::pattern::{short, validate_go_regex};
use crate::yaml_v3::{parse_with_lines, YamlVal};
use crate::{lower, Error};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_SCHEMA_VERSION: i64 = 1;
const MAX_CONDITION_DEPTH: usize = 64;
const MAX_DEEP_GLOBS: usize = 2;

pub fn load_file(path: &Path) -> Result<Policy, Error> {
    let text = fs::read_to_string(path).map_err(|e| {
        let message = format!("read policy {}: {e}", path.display());
        if e.kind() == std::io::ErrorKind::InvalidData {
            // The previous YAML decoder also accepted UTF-16 with a byte order mark.
            Error::only_new(message)
        } else {
            Error::new(message)
        }
    })?;
    let pol = parse_policy_str(&text, &path.display().to_string())?;
    validate_policy(&pol)?;
    Ok(pol)
}

pub fn load_dir(path: &Path) -> Result<Vec<Policy>, Error> {
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(path)
        .map_err(|e| Error::new(format!("read policy dir {}: {e}", path.display())))?
    {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.ends_with(".yaml") || s.ends_with(".yml") {
            files.push(entry.path());
        }
    }
    files.sort();
    let mut out = Vec::with_capacity(files.len());
    for f in &files {
        out.push(load_file(f).map_err(|e| e.at(f.display()))?);
    }
    validate_policy_set(&out)?;
    Ok(out)
}

pub fn parse_policy_str(text: &str, path_label: &str) -> Result<Policy, Error> {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    if stripped.trim().is_empty() {
        return Err(Error::new(format!(
            "policy file {path_label:?} is empty or comment-only; refusing a permissive policy shell"
        )));
    }
    let mut lines = HashMap::new();
    let docs = parse_with_lines(text, &mut lines)?;
    if docs.is_empty() || is_null(&docs[0]) {
        return Err(Error::new(format!(
            "policy file {path_label:?} is empty or comment-only; refusing a permissive policy shell"
        )));
    }
    for extra in &docs[1..] {
        if !is_null(extra) {
            return Err(Error::new(
                "parse policy YAML: a policy file is exactly one YAML document; content after a `---` separator would be silently ignored",
            ));
        }
    }
    let root = as_mapping(&docs[0], "policy")?;

    // Validate schema_version from the raw document before any other check.
    let mut schema_version = DEFAULT_SCHEMA_VERSION;
    if let Some(sv) = map_get(root, "schema_version") {
        let n = as_whole_int(sv).ok_or_else(|| {
            Error::new(format!(
                "unsupported schema_version {} (supported: 1, 2; must be an unquoted whole number)",
                yaml_display(sv)
            ))
        })?;
        if n != DEFAULT_SCHEMA_VERSION && n != 2 {
            return Err(Error::new(format!(
                "unsupported schema_version {n} (supported: 1, 2)"
            )));
        }
        schema_version = n;
    }

    let decoded = decode_policy(root, &docs[0], schema_version, path_label);
    if schema_version != 2 {
        return decoded;
    }
    let id = map_get(root, "policy_id")
        .and_then(|v| decode_string(v, "policy_id").ok())
        .unwrap_or_default();
    let mut p = decoded.map_err(|e| e.at(format!("policy {id:?}")).locate(path_label, &lines))?;
    p.source_lines = lines.into();
    Ok(p)
}

fn decode_policy(
    root: &[(String, YamlVal)],
    doc: &YamlVal,
    schema_version: i64,
    path_label: &str,
) -> Result<Policy, Error> {
    let v2 = schema_version == 2;
    if map_get(root, "deep_evaluation").is_some() {
        return Err(Error::new(
            "decode policy: field \"deep_evaluation\" was removed; use the \"llm_classify\" condition in a rule instead",
        ).key("deep_evaluation"));
    }

    // Mirror Go json.Marshal(raw): reject any NaN or +/-Inf anywhere in the document.
    check_json_finite(doc, "")?;

    let mut policy = Policy {
        schema_version,
        source_path: if v2 {
            path_label.to_owned()
        } else {
            String::new()
        },
        ..Policy::default()
    };

    let mut status_raw: Option<String> = None;
    let mut mode_raw: Option<String> = None;

    decode_fields(doc, "", |k, v, _| {
        match k {
            "schema_version" => {}
            "lists" if v2 => policy.lists = crate::version2::definitions(v, k)?,
            "patterns" if v2 => policy.patterns = crate::version2::definitions(v, k)?,
            "tests" if v2 => policy.tests = crate::version2::tests(v)?,
            "policy_id" => policy.policy_id = decode_string(v, k)?,
            "org_id" => policy.org_id = decode_string(v, k)?,
            "name" => policy.name = decode_string(v, k)?,
            "description" => policy.description = decode_string(v, k)?,
            "version" => {
                let n = decode_int(v, k)?;
                if u32::try_from(n).is_err() {
                    return Err(Error::only_new(format!(
                        "decode policy: version {n} must fit in an unsigned 32-bit integer (0..={})",
                        u32::MAX
                    )));
                }
                policy.version = n;
            }
            "priority" => policy.priority = decode_int(v, k)?,
            "status" => status_raw = Some(decode_string(v, k)?),
            "mode" => mode_raw = Some(decode_string(v, k)?),
            "scope" if !is_null(v) => policy.scope = decode_scope(v, k)?,
            "source_documents" if !is_null(v) => {
                policy.source_documents = decode_source_docs(v, k)?
            }
            "rules" if !is_null(v) => {
                policy.rules_explicit = true;
                policy.rules = decode_rules(v, k, v2)?;
            }
            "compliance" if !is_null(v) => policy.compliance = decode_compliance(v, k)?,
            "created_by" => policy.created_by = decode_string(v, k)?,
            "approved_by" => policy.approved_by = decode_string(v, k)?,
            "created_at" if !is_null(v) => policy.created_at = decode_timestamp(v, k)?,
            "updated_at" if !is_null(v) => policy.updated_at = decode_timestamp(v, k)?,
            "approved_at" if !is_null(v) => policy.approved_at = Some(decode_timestamp(v, k)?),
            "scope" | "source_documents" | "rules" | "compliance" | "created_at" | "updated_at"
            | "approved_at" => {}
            _ => return Ok(false),
        }
        Ok(true)
    })?;

    if policy.policy_id.trim().is_empty() {
        return Err(Error::new(format!(
            "policy file {path_label:?}: policy_id is required and must not be blank"
        ))
        .key("policy_id"));
    }
    if let Some(s) = status_raw.filter(|s| !s.is_empty()) {
        policy.status = PolicyStatus::parse(&s).ok_or_else(|| {
            Error::new(format!(
                "policy {:?}: unknown status {} (must be draft|review|approved|archived)",
                policy.policy_id,
                short(&s)
            ))
            .key("status")
        })?;
    }
    if let Some(m) = mode_raw.filter(|m| !m.is_empty()) {
        policy.mode = PolicyMode::parse(&m).ok_or_else(|| {
            Error::new(format!(
                "policy {:?}: unknown mode {} (must be shadow|enforcement)",
                policy.policy_id,
                short(&m)
            ))
            .key("mode")
        })?;
    }
    Ok(policy)
}

fn check_json_finite(y: &YamlVal, path: &str) -> Result<(), Error> {
    match y {
        YamlVal::Float(f) if !f.is_finite() => Err(Error::new(format!(
            "yaml to JSON: unsupported float value {f}"
        ))),
        YamlVal::Timestamp { json_err: true, .. } => Err(Error::new(
            "yaml to JSON: timezone hour outside of range [0,23]",
        )),
        YamlVal::Seq(xs) => xs
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| check_json_finite(x, &format!("{path}[{i}]"))),
        YamlVal::Map(pairs) => pairs
            .iter()
            .try_for_each(|(k, v)| check_json_finite(v, &join_path(path, k))),
        _ => Ok(()),
    }
    .map_err(|e| e.key(path))
}

fn is_null(y: &YamlVal) -> bool {
    matches!(y, YamlVal::Null)
}

fn yaml_display(y: &YamlVal) -> String {
    match y {
        YamlVal::Null => "null".into(),
        YamlVal::Bool(b) => b.to_string(),
        YamlVal::Int(i) => i.to_string(),
        YamlVal::Uint(u) => u.to_string(),
        YamlVal::Float(f) => f.to_string(),
        YamlVal::String(s) => short(s),
        YamlVal::Timestamp { json, .. } => json.clone(),
        _ => short(&format!("{y:?}")),
    }
}

fn as_whole_int(y: &YamlVal) -> Option<i64> {
    match y {
        YamlVal::Int(i) => Some(*i),
        YamlVal::Float(f) => {
            let v = *f;
            if v.is_finite()
                && v.fract() == 0.0
                && v >= (i64::MIN as f64)
                && v < 9223372036854775808.0
            {
                Some(v as i64)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn as_mapping<'a>(y: &'a YamlVal, path: &str) -> Result<&'a [(String, YamlVal)], Error> {
    match y {
        YamlVal::Map(m) => Ok(m),
        _ => Err(Error::new(format!("decode policy: expected mapping at {path}")).key(path)),
    }
}

fn map_get<'a>(m: &'a [(String, YamlVal)], key: &str) -> Option<&'a YamlVal> {
    // Last occurrence wins if two different-typed keys stringified to the same name.
    m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn join_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_string()
    } else {
        format!("{parent}.{child}")
    }
}

fn decode_string(y: &YamlVal, path: &str) -> Result<String, Error> {
    match y {
        YamlVal::Null => Ok(String::new()),
        YamlVal::String(s) => Ok(s.clone()),
        // Go json.Marshal encodes time.Time as an RFC3339Nano JSON string.
        YamlVal::Timestamp { json, .. } => Ok(json.clone()),
        _ => Err(Error::new(format!(
            "decode policy: expected string at {path}, got {}",
            yaml_display(y)
        ))),
    }
}

fn decode_int(y: &YamlVal, path: &str) -> Result<i64, Error> {
    match y {
        YamlVal::Null => Ok(0),
        YamlVal::Int(i) => Ok(*i),
        YamlVal::Uint(u) => {
            if *u <= i64::MAX as u64 {
                Ok(*u as i64)
            } else {
                Err(Error::new(format!(
                    "decode policy: integer {u} overflows int64 at {path}"
                )))
            }
        }
        YamlVal::Float(f) => {
            // Mirror Go json.Marshal(f) -> json.Unmarshal(&int):
            // 1.0 marshals as "1" (accepted); 1.5 -> "1.5" (rejected); 1e21 -> "1e+21" (rejected).
            if !f.is_finite() {
                return Err(Error::new(format!(
                    "decode policy: non-finite float at {path}"
                )));
            }
            let mut s = String::new();
            write_go_json_float(&mut s, *f);
            if s == "-0" {
                return Ok(0);
            }
            s.parse::<i64>().map_err(|_| {
                Error::new(format!(
                    "decode policy: expected integer at {path}, got {s}"
                ))
            })
        }
        _ => Err(Error::new(format!(
            "decode policy: expected integer at {path}, got {}",
            yaml_display(y)
        ))),
    }
}

fn decode_bool(y: &YamlVal, path: &str) -> Result<bool, Error> {
    match y {
        YamlVal::Null => Ok(false),
        YamlVal::Bool(b) => Ok(*b),
        _ => Err(Error::new(format!(
            "decode policy: expected boolean at {path}, got {}",
            yaml_display(y)
        ))),
    }
}

pub(crate) fn decode_fields(
    y: &YamlVal,
    path: &str,
    mut f: impl FnMut(&str, &YamlVal, &str) -> Result<bool, Error>,
) -> Result<(), Error> {
    for (key, v) in as_mapping(y, path)? {
        let cp = join_path(path, key);
        if !f(key.as_str(), v, &cp).map_err(|e| e.key(&cp))? {
            return Err(
                Error::new(format!("decode policy: unknown field {key:?} at {cp}")).key(cp),
            );
        }
    }
    Ok(())
}

fn decode_seq<T>(
    y: &YamlVal,
    path: &str,
    expected: &str,
    allow_null: bool,
    mut f: impl FnMut(&YamlVal, &str) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    if allow_null && is_null(y) {
        return Ok(Vec::new());
    }
    let YamlVal::Seq(seq) = y else {
        return Err(Error::new(format!(
            "decode policy: expected {expected} at {path}"
        )));
    };
    seq.iter()
        .enumerate()
        .map(|(i, item)| {
            let path = format!("{path}[{i}]");
            f(item, &path).map_err(|e| e.key(path))
        })
        .collect()
}

fn decode_string_vec(y: &YamlVal, path: &str) -> Result<Vec<String>, Error> {
    decode_seq(y, path, "list of strings", true, decode_string)
}

fn decode_int_vec(y: &YamlVal, path: &str) -> Result<Vec<i64>, Error> {
    decode_seq(y, path, "list of integers", true, decode_int)
}

fn decode_timestamp(y: &YamlVal, path: &str) -> Result<String, Error> {
    match y {
        YamlVal::Timestamp { json, .. } => Ok(json.clone()),
        YamlVal::String(s) => {
            // Quoted times require padded dates, minutes and seconds. The hour may be short.
            let b = s.as_bytes();
            let h = if b.get(12) == Some(&b':') { 12 } else { 13 };
            if b.get(10) == Some(&b'T')
                && b.get(7) == Some(&b'-')
                && b.get(h) == Some(&b':')
                && b.get(h + 3) == Some(&b':')
                && b.get(h + 6)
                    .is_some_and(|c| matches!(c, b'.' | b',' | b'Z' | b'+' | b'-'))
            {
                if let Some((json, _, false)) = crate::yaml_v3::parse_yaml_timestamp(s) {
                    return Ok(json);
                }
            }
            Err(format!("decode policy: invalid timestamp {} at {path}", short(s)).into())
        }
        _ => Err(Error::new(format!(
            "decode policy: expected timestamp at {path}, got {}",
            yaml_display(y)
        ))),
    }
}

/// Decodes a YAML node into `domain::Value` matching Go's `json.Marshal` -> `json.Unmarshal(&any)`.
/// Every JSON number becomes `Value::Float(f64)` (rounding integers above 2^53 to IEEE-754 double).
fn decode_value(y: &YamlVal, path: &str) -> Result<Value, Error> {
    match y {
        YamlVal::Null => Ok(Value::Null),
        YamlVal::Bool(b) => Ok(Value::Bool(*b)),
        YamlVal::Int(i) => Ok(Value::Float(*i as f64)),
        YamlVal::Uint(u) => Ok(Value::Float(*u as f64)),
        YamlVal::Float(f) => {
            if !f.is_finite() {
                return Err(Error::new(format!(
                    "decode policy: non-finite float at {path}"
                )));
            }
            Ok(Value::Float(*f))
        }
        YamlVal::String(s) => Ok(Value::String(s.clone())),
        YamlVal::Timestamp { json, .. } => Ok(Value::String(json.clone())),
        YamlVal::Seq(xs) => {
            let mut out = Vec::with_capacity(xs.len());
            for (i, x) in xs.iter().enumerate() {
                out.push(decode_value(x, &format!("{path}[{i}]"))?);
            }
            Ok(Value::Array(out))
        }
        YamlVal::Map(m) => {
            let mut out = BTreeMap::new();
            for (ks, v) in m {
                out.insert(ks.clone(), decode_value(v, &join_path(path, ks))?);
            }
            Ok(Value::Object(out))
        }
    }
}

fn decode_scope(y: &YamlVal, path: &str) -> Result<PolicyScope, Error> {
    let mut s = PolicyScope::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "org_ids" => s.org_ids = decode_string_vec(v, cp)?,
            "agent_ids" => s.agent_ids = decode_string_vec(v, cp)?,
            "tool_names" => s.tool_names = decode_string_vec(v, cp)?,
            "tool_groups" => s.tool_groups = decode_string_vec(v, cp)?,
            "intentionally_global" => s.intentionally_global = decode_bool(v, cp)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(s)
}

fn decode_source_docs(y: &YamlVal, path: &str) -> Result<Vec<SourceDocument>, Error> {
    decode_seq(y, path, "list", false, |item, ip| {
        let mut d = SourceDocument::default();
        decode_fields(item, ip, |k, v, cp| {
            match k {
                "document_id" => d.document_id = decode_string(v, cp)?,
                "title" => d.title = decode_string(v, cp)?,
                "version" => d.version = decode_string(v, cp)?,
                "path" => d.path = decode_string(v, cp)?,
                "content_hash" => d.content_hash = decode_string(v, cp)?,
                "uploaded_at" if !is_null(v) => d.uploaded_at = Some(decode_timestamp(v, cp)?),
                "uploaded_at" => {}
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(d)
    })
}

fn decode_compliance(y: &YamlVal, path: &str) -> Result<BTreeMap<String, Vec<String>>, Error> {
    as_mapping(y, path)?
        .iter()
        .map(|(k, v)| Ok((k.clone(), decode_string_vec(v, &join_path(path, k))?)))
        .collect()
}

fn decode_rules(y: &YamlVal, path: &str, v2: bool) -> Result<Vec<Rule>, Error> {
    decode_seq(y, path, "list", false, |item, raw_ip| {
        let m = as_mapping(item, raw_ip)?;
        let mut r = Rule::default();
        decode_fields(item, raw_ip, |k, v, cp| {
            match k {
                "rule_id" => r.rule_id = decode_string(v, cp)?,
                "name" => r.name = decode_string(v, cp)?,
                "description" => r.description = decode_string(v, cp)?,
                "rule_type" => r.rule_type = decode_string(v, cp)?,
                "enabled" if !is_null(v) => r.enabled = Some(decode_bool(v, cp)?),
                "conditions" if !is_null(v) => r.conditions = decode_condition(v, cp, v2)?,
                "effect" => r.effect = decode_string(v, cp)?,
                "effect_config" if !is_null(v) => r.effect_config = decode_effect_config(v, cp)?,
                "citation" if !is_null(v) => r.citation = decode_citation(v, cp)?,
                "enabled" | "conditions" | "effect_config" | "citation" => {}
                "priority" => r.priority = decode_int(v, cp)?,
                _ => return Ok(false),
            }
            Ok(true)
        })
        .map_err(|e| {
            if v2 {
                let id = map_get(m, "rule_id").map(yaml_display).unwrap_or_default();
                e.at(format!("rule {id}"))
            } else {
                e
            }
        })?;
        Ok(r)
    })
}

fn decode_effect_config(y: &YamlVal, path: &str) -> Result<EffectConfig, Error> {
    let mut ec = EffectConfig::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "severity" => ec.severity = decode_string(v, cp)?,
            "escalate_to" => ec.escalate_to = decode_string(v, cp)?,
            "timeout_minutes" => ec.timeout_minutes = decode_int(v, cp)?,
            "suggested_response" => ec.suggested_response = decode_string(v, cp)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(ec)
}

fn decode_citation(y: &YamlVal, path: &str) -> Result<Citation, Error> {
    let mut c = Citation::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "document_id" => c.document_id = decode_string(v, cp)?,
            "document_title" => c.document_title = decode_string(v, cp)?,
            "section" => c.section = decode_string(v, cp)?,
            "page" => c.page = decode_int(v, cp)?,
            "line" => c.line = decode_int(v, cp)?,
            "excerpt" => c.excerpt = decode_string(v, cp)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(c)
}

fn decode_condition(y: &YamlVal, path: &str, v2: bool) -> Result<Condition, Error> {
    let mut c = Condition::default();
    if v2 {
        c.source_key = path.to_owned();
    }

    decode_fields(y, path, |k, v, cp| {
        match k {
            "and" | "or" => {
                let children = decode_seq(v, cp, "list", true, |s, p| decode_condition(s, p, v2))?;
                if v2 && children.is_empty() {
                    return Err(format!("{cp} must contain a condition").into());
                }
                if k == "and" {
                    c.and = children
                } else {
                    c.or = children
                }
            }
            "not" if v2 && is_null(v) => {
                return Err(format!("{cp} must contain a condition").into())
            }
            "field" | "operator"
                if v2 && (is_null(v) || matches!(v, YamlVal::String(s) if s.trim().is_empty())) =>
            {
                return Err(format!("{cp} cannot be empty").into())
            }
            "not" if !is_null(v) => c.not = Some(Box::new(decode_condition(v, cp, v2)?)),
            "field" => c.field = decode_string(v, cp)?,
            "operator" => c.operator = decode_string(v, cp)?,
            "value" => c.value = Some(decode_value(v, cp)?),
            "sql_classify" if !is_null(v) => c.sql_classify = Some(decode_sql_classify(v, cp)?),
            "path_classify" if !is_null(v) => c.path_classify = Some(decode_path_classify(v, cp)?),
            "shell_classify" if !is_null(v) => {
                c.shell_classify = Some(decode_shell_classify(v, cp)?)
            }
            "plugin" if v2 => c.plugin = Some(crate::version2::plugin(v, cp)?),
            "llm_classify" if !is_null(v) => c.llm_classify = Some(decode_llm_classify(v, cp)?),
            "write_classify" if !is_null(v) => {
                c.write_classify = Some(decode_write_classify(v, cp)?)
            }
            "http_classify" if !is_null(v) => c.http_classify = Some(decode_http_classify(v, cp)?),
            "not" | "sql_classify" | "path_classify" | "shell_classify" | "llm_classify"
            | "write_classify" | "http_classify" => {}
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(c)
}

fn decode_sql_classify(y: &YamlVal, path: &str) -> Result<String, Error> {
    let m = as_mapping(y, path)?;
    match map_get(m, "dialect") {
        Some(v) => decode_string(v, &join_path(path, "dialect"))
            .map_err(|e| e.key(join_path(path, "dialect"))),
        None => Ok(String::new()),
    }
}

fn decode_path_classify(y: &YamlVal, path: &str) -> Result<PathClassify, Error> {
    let mut p = PathClassify::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "field" => p.field = decode_string(v, cp)?,
            "require" if !is_null(v) => {
                let r = &mut p.require;
                decode_fields(v, cp, |rk, rv, rcp| {
                    match rk {
                        "clean_first" => r.clean_first = decode_bool(rv, rcp)?,
                        "absolute_only" => r.absolute_only = decode_bool(rv, rcp)?,
                        "resolve_symlinks" => r.resolve_symlinks = decode_bool(rv, rcp)?,
                        "deny_on_resolve_failure" => {
                            r.deny_on_resolve_failure = decode_bool(rv, rcp)?
                        }
                        "denied_canonical_prefixes" => {
                            r.denied_canonical_prefixes = decode_string_vec(rv, rcp)?
                        }
                        "allowed_canonical_prefixes" => {
                            r.allowed_canonical_prefixes = decode_string_vec(rv, rcp)?
                        }
                        "deny_shell_metas" => r.deny_shell_metas = decode_bool(rv, rcp)?,
                        "include_backslash" => r.include_backslash = decode_bool(rv, rcp)?,
                        "max_path_length" => r.max_path_length = decode_int(rv, rcp)?,
                        _ => return Ok(false),
                    }
                    Ok(true)
                })?;
            }
            "require" => {}
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(p)
}

fn decode_shell_classify(y: &YamlVal, path: &str) -> Result<ShellClassify, Error> {
    let mut s = ShellClassify::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "field" => s.field = decode_string(v, cp)?,
            "require" if !is_null(v) => {
                let r = &mut s.require;
                decode_fields(v, cp, |rk, rv, rcp| {
                    match rk {
                        "argv0_allowlist" => r.argv0_allowlist = decode_string_vec(rv, rcp)?,
                        "argv_deny_patterns" => r.argv_deny_patterns = decode_string_vec(rv, rcp)?,
                        "max_argc" => r.max_argc = decode_int(rv, rcp)?,
                        "denied_argv_paths" => r.denied_argv_paths = decode_string_vec(rv, rcp)?,
                        "resolve_symlinks" => r.resolve_symlinks = decode_bool(rv, rcp)?,
                        "argv_env_pattern_deny" => {
                            r.argv_env_pattern_deny = decode_string(rv, rcp)?
                        }
                        _ => return Ok(false),
                    }
                    Ok(true)
                })?;
            }
            "require" => {}
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(s)
}

fn decode_llm_classify(y: &YamlVal, path: &str) -> Result<LlmClassify, Error> {
    let mut l = LlmClassify::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "prompt_field" => l.prompt_field = decode_string(v, cp)?,
            "image_url_field" => l.image_url_field = decode_string(v, cp)?,
            "forbidden" => l.forbidden = decode_string_vec(v, cp)?,
            "backend" => l.backend = decode_string(v, cp)?,
            "model" => l.model = decode_string(v, cp)?,
            "ollama_url" => l.ollama_url = decode_string(v, cp)?,
            "timeout_seconds" => l.timeout_seconds = decode_int(v, cp)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(l)
}

fn decode_write_classify(y: &YamlVal, path: &str) -> Result<WriteClassify, Error> {
    let mut w = WriteClassify::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "path_field" => w.path_field = decode_string(v, cp)?,
            "content_field" => w.content_field = decode_string(v, cp)?,
            "require" if !is_null(v) => {
                let r = &mut w.require;
                decode_fields(v, cp, |rk, rv, rcp| {
                    match rk {
                        "allowed_path_prefixes" => {
                            r.allowed_path_prefixes = decode_string_vec(rv, rcp)?
                        }
                        "denied_path_prefixes" => {
                            r.denied_path_prefixes = decode_string_vec(rv, rcp)?
                        }
                        "resolve_symlinks" => r.resolve_symlinks = decode_bool(rv, rcp)?,
                        "max_bytes" => r.max_bytes = decode_int(rv, rcp)?,
                        "denied_content_regex" => {
                            r.denied_content_regex = decode_string_vec(rv, rcp)?
                        }
                        _ => return Ok(false),
                    }
                    Ok(true)
                })?;
            }
            "require" => {}
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(w)
}

fn decode_http_classify(y: &YamlVal, path: &str) -> Result<HttpClassify, Error> {
    let mut h = HttpClassify::default();
    decode_fields(y, path, |k, v, cp| {
        match k {
            "url_field" => h.url_field = decode_string(v, cp)?,
            "method_field" => h.method_field = decode_string(v, cp)?,
            "require" if !is_null(v) => {
                let r = &mut h.require;
                decode_fields(v, cp, |rk, rv, rcp| {
                    match rk {
                        "allowed_hosts" => r.allowed_hosts = decode_string_vec(rv, rcp)?,
                        "denied_hosts" => r.denied_hosts = decode_string_vec(rv, rcp)?,
                        "allowed_schemes" => r.allowed_schemes = decode_string_vec(rv, rcp)?,
                        "allowed_methods" => r.allowed_methods = decode_string_vec(rv, rcp)?,
                        "denied_methods" => r.denied_methods = decode_string_vec(rv, rcp)?,
                        "allowed_ports" => r.allowed_ports = decode_int_vec(rv, rcp)?,
                        "denied_ports" => r.denied_ports = decode_int_vec(rv, rcp)?,
                        _ => return Ok(false),
                    }
                    Ok(true)
                })?;
            }
            "require" => {}
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(h)
}

/// Validates a single policy after expanding version 2 references.
pub fn validate_policy(p: &Policy) -> Result<(), Error> {
    if p.schema_version == 2 {
        return crate::version2::prepare(p)
            .and_then(|(expanded, _)| validate_rules(&expanded))
            .map_err(|e| {
                e.at(format!("policy {:?}", p.policy_id))
                    .locate(&p.source_path, &p.source_lines)
            });
    }
    validate_rules(p)
}

fn validate_rules(p: &Policy) -> Result<(), Error> {
    let mut seen_rule_ids = HashSet::with_capacity(p.rules.len());
    for (i, r) in p.rules.iter().enumerate() {
        if !seen_rule_ids.insert(r.rule_id.as_str()) {
            return Err(Error::new(format!(
                "policy {:?}: duplicate rule_id {:?}",
                p.policy_id, r.rule_id
            ))
            .key(format!("rules[{i}].rule_id")));
        }
        if Effect::parse(&r.effect).is_none() {
            return Err(Error::new(format!(
                "policy {:?}: rule {:?} has unknown effect {} (must be one of allow|flag|escalate|deny)",
                p.policy_id, r.rule_id, short(&r.effect)
            )).key(format!("rules[{i}].effect")));
        }
        validate_condition(
            &r.conditions,
            &format!("rule {:?}", r.rule_id),
            0,
            false,
            p.schema_version == 2,
        )
        .map_err(|e| {
            if p.schema_version == 2 {
                e.key(format!("rules[{i}].conditions"))
            } else {
                e.at(format!("policy {:?}", p.policy_id))
            }
        })?;
    }
    Ok(())
}

pub fn validate_policy_set(policies: &[Policy]) -> Result<(), Error> {
    let mut seen: HashMap<(&str, i64), usize> = HashMap::with_capacity(policies.len());
    for (i, p) in policies.iter().enumerate() {
        validate_policy(p)?;
        let key = (p.policy_id.as_str(), p.version);
        if let Some(&first) = seen.get(&key) {
            return Err(Error::new(format!(
                "duplicate policy identity policy_id={:?} version={} at indexes {first} and {i}",
                p.policy_id, p.version
            )));
        }
        seen.insert(key, i);
    }
    Ok(())
}

fn validate_condition(
    c: &Condition,
    ctx: &str,
    depth: usize,
    under_not: bool,
    v2: bool,
) -> Result<(), Error> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(Error::new(format!(
            "{ctx}: condition tree deeper than {MAX_CONDITION_DEPTH} nodes"
        )));
    }
    let has_and = !c.and.is_empty();
    let has_or = !c.or.is_empty();
    let has_not = c.not.is_some();
    let has_leaf = !c.field.is_empty() && !c.operator.is_empty();

    let classes = usize::from(c.sql_classify.is_some())
        + usize::from(c.path_classify.is_some())
        + usize::from(c.shell_classify.is_some())
        + usize::from(c.plugin.is_some())
        + usize::from(c.llm_classify.is_some())
        + usize::from(c.write_classify.is_some())
        + usize::from(c.http_classify.is_some());

    let populated = classes
        + [has_and, has_or, has_not, has_leaf]
            .into_iter()
            .filter(|v| *v)
            .count();
    let any_leaf = !c.field.is_empty() || !c.operator.is_empty() || c.value.is_some();
    let k = if !c.field.is_empty() {
        "field"
    } else if !c.operator.is_empty() {
        "operator"
    } else {
        "value"
    };
    if populated == 0 {
        return Err(c.at(k, format!("{ctx}: empty condition").into()));
    }
    if v2 && (has_and || has_or || has_not) && any_leaf {
        return Err(c.at(
            k,
            format!("{ctx}: do not mix and/or/not with field, operator, or value in one condition")
                .into(),
        ));
    }
    if populated > 1 {
        return Err(format!("{ctx}: condition has multiple populated forms").into());
    }
    if c.plugin.is_some() && (under_not || any_leaf) {
        return Err(format!("{ctx}: use plugin as a separate condition outside not").into());
    }
    if under_not && classes > 0 {
        return Err(Error::new(format!(
            "{ctx}: a classifier leaf may not appear under a not: node"
        )));
    }

    for (name, children) in [("and", &c.and), ("or", &c.or)] {
        for (i, sub) in children.iter().enumerate() {
            validate_condition(sub, &format!("{ctx}/{name}[{i}]"), depth + 1, under_not, v2)
                .map_err(|e| e.key(&sub.source_key))?;
        }
    }
    if let Some(ref sub) = c.not {
        validate_condition(sub, &format!("{ctx}/not"), depth + 1, true, v2)
            .map_err(|e| e.key(&sub.source_key))?;
    }

    for (k, name) in c.referenced_fields() {
        if (name.starts_with("call.") && !v2) || (v2 && !crate::compile::is_known_field_name(name))
        {
            let msg = format!(
                "{ctx}: unknown field {}, use a documented envelope field or a supported call field in schema_version: 2",
                short(name)
            );
            return Err(c.at(k, if v2 { msg.into() } else { Error::only_new(msg) }));
        }
    }
    if v2 && matches!(c.operator.as_str(), "inside" | "outside") {
        if under_not {
            let other = if c.operator == "inside" {
                "outside"
            } else {
                "inside"
            };
            return Err(c.at(
                "operator",
                format!("{ctx}: use {other} instead of not with {}", c.operator).into(),
            ));
        }
        crate::version2::folders(c, "/home", true).map_err(|e| c.at("value", e.at(ctx)))?;
    } else if has_leaf {
        validate_operator_value(c, ctx)?;
    }

    if let Some(ref l) = c.llm_classify {
        let pfx = format!("{ctx}/llm_classify");
        let err = |key: &str, msg: &str| {
            Err(c.at(
                &format!("llm_classify.{key}"),
                format!("{pfx}: {msg}").into(),
            ))
        };
        if l.prompt_field.is_empty() {
            return err("prompt_field", "prompt_field is required");
        }
        match l.backend.as_str() {
            "" | "ollama" => {}
            "systemone" => {
                if !l.ollama_url.is_empty() {
                    return err(
                        "ollama_url",
                        "ollama_url is not used by backend \"systemone\"",
                    );
                }
                if !l.image_url_field.is_empty() {
                    return err(
                        "image_url_field",
                        "image_url_field is not supported by backend \"systemone\"",
                    );
                }
            }
            other => return err("backend", &format!("unknown backend {}", short(other))),
        }
        if !l.ollama_url.is_empty() {
            if !(l.ollama_url.starts_with("http://") || l.ollama_url.starts_with("https://")) {
                return err("ollama_url", "ollama_url: scheme must be http or https");
            }
            if l.ollama_url.contains('@') {
                return err("ollama_url", "ollama_url: userinfo in URL not allowed");
            }
        }
        if !(0..=120).contains(&l.timeout_seconds) {
            return err("timeout_seconds", "timeout_seconds must be in [0, 120]");
        }
        if l.forbidden.is_empty() || l.forbidden.len() > 64 {
            return err("forbidden", "forbidden list must contain 1..=64 labels");
        }
        let mut seen = HashSet::new();
        for (i, lbl) in l.forbidden.iter().enumerate() {
            let norm = lower(lbl.trim());
            let reason = match norm.as_str() {
                "" => "is whitespace-only",
                "safe" | "model_refused" | "ambiguous" | "unknown_label" | "error" => {
                    "uses reserved label"
                }
                _ if lbl.contains([',', '\n', '\r', '"', '\t']) => "contains disallowed char",
                _ if !seen.insert(norm.clone()) => "is duplicate",
                _ => continue,
            };
            return err(
                "forbidden",
                &format!("forbidden[{i}] {reason}: {}", short(lbl)),
            );
        }
    }

    let pattern = |key: &str, pat: &str| {
        validate_go_regex(pat).map_err(|e| c.at(key, e.at(format!("{ctx}/{key}: {}", short(pat)))))
    };
    let prefixes = |key: &str, values: &[String]| {
        for prefix in values {
            let count = prefix.split('/').filter(|&seg| seg == "**").count();
            if key.starts_with("write_classify.") && prefix.trim().is_empty() {
                return Err(c.at(
                    key,
                    format!("{ctx}/{key}: path prefix entry is blank").into(),
                ));
            }
            if count > MAX_DEEP_GLOBS {
                let msg = format!(
                    "{ctx}/{key}: prefix {} has {count} ** wildcards, max allowed is {MAX_DEEP_GLOBS}",
                    short(prefix)
                );
                return Err(c.at(key, msg.into()));
            }
        }
        Ok(())
    };
    if let Some(sc) = &c.shell_classify {
        let req = &sc.require;
        for pat in &req.argv_deny_patterns {
            pattern("shell_classify.require.argv_deny_patterns", pat)?;
        }
        if !req.argv_env_pattern_deny.is_empty() {
            pattern(
                "shell_classify.require.argv_env_pattern_deny",
                &req.argv_env_pattern_deny,
            )
            .map_err(|mut e| {
                // 0.8.1 only validated argv_deny_patterns.
                e.only_new = true;
                e
            })?;
        }
        prefixes(
            "shell_classify.require.denied_argv_paths",
            &req.denied_argv_paths,
        )?;
    }
    if let Some(pc) = &c.path_classify {
        let req = &pc.require;
        prefixes(
            "path_classify.require.denied_canonical_prefixes",
            &req.denied_canonical_prefixes,
        )?;
        prefixes(
            "path_classify.require.allowed_canonical_prefixes",
            &req.allowed_canonical_prefixes,
        )?;
    }
    if let Some(wc) = &c.write_classify {
        let req = &wc.require;
        prefixes(
            "write_classify.require.allowed_path_prefixes",
            &req.allowed_path_prefixes,
        )?;
        prefixes(
            "write_classify.require.denied_path_prefixes",
            &req.denied_path_prefixes,
        )?;
        for pat in &req.denied_content_regex {
            pattern("write_classify.require.denied_content_regex", pat)?;
        }
        if req.max_bytes < 0 {
            return Err(c.at(
                "write_classify.require.max_bytes",
                format!("{ctx}/write_classify: max_bytes must be >= 0").into(),
            ));
        }
    }
    Ok(())
}

fn validate_operator_value(c: &Condition, ctx: &str) -> Result<(), Error> {
    use Value::*;
    let op = c.operator.as_str();
    let value = c.value.as_ref();
    let err = |msg: &str| {
        c.at(
            if value.is_some() { "value" } else { "operator" },
            format!("{ctx}: operator {} requires {msg}", short(op)).into(),
        )
    };
    match (op, value) {
        ("gt" | "gte" | "lt" | "lte", Some(Int(_) | Float(_))) => Ok(()),
        ("gt" | "gte" | "lt" | "lte", Some(String(s))) if parse_go_float_untrimmed(s).is_some() => {
            Ok(())
        }
        ("gt" | "gte" | "lt" | "lte", Some(String(s))) => {
            Err(err(&format!("a numeric value, got {}", short(s))))
        }
        ("gt" | "gte" | "lt" | "lte", _) => Err(err("a numeric value")),
        ("regex", Some(String(s))) => validate_go_regex(s).map_err(|e| {
            c.at(
                "value",
                e.at(format!("{ctx}: regex value {} does not compile", short(s))),
            )
        }),
        ("in" | "not_in", Some(Array(_))) => Ok(()),
        ("in" | "not_in", _) => Err(err("a list value")),
        (
            "gt_field" | "lt_field" | "contains" | "not_contains" | "starts_with" | "ends_with",
            Some(String(_)),
        ) => Ok(()),
        ("gt_field" | "lt_field", _) => Err(err("a field name string")),
        ("contains" | "not_contains" | "starts_with" | "ends_with" | "regex", _) => {
            Err(err("a string value"))
        }
        ("exists", None | Some(Null | Bool(_))) => Ok(()),
        ("exists", _) => Err(err("a bool value (or none)")),
        ("eq" | "neq", None | Some(Null)) => Err(err("a typed value, got nil")),
        ("eq" | "neq", _) => Ok(()),
        _ => Err(c.at(
            "operator",
            format!("{ctx}: unknown operator {}", short(op)).into(),
        )),
    }
}

/// Parses a number after trimming whitespace, as in tg_parse_number.
pub fn parse_go_float(raw: &str) -> Option<f64> {
    parse_go_float_untrimmed(raw.trim())
}

/// Parses a float using Go strconv.ParseFloat(s, 64) WITHOUT trimming whitespace.
pub fn parse_go_float_untrimmed(s: &str) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(lower.as_str(), "inf" | "+inf" | "infinity" | "+infinity") {
        return Some(f64::INFINITY);
    }
    if matches!(lower.as_str(), "-inf" | "-infinity") {
        return Some(f64::NEG_INFINITY);
    }
    if lower == "nan" {
        return Some(f64::NAN);
    }
    if lower.starts_with("0b") || lower.starts_with("+0b") || lower.starts_with("-0b") {
        return None;
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
        (1.0, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (-1.0, r)
    } else {
        (1.0, s)
    };
    if rest.is_empty() {
        return None;
    }
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        return parse_go_hex_float(sign, hex);
    }
    if !valid_go_decimal_underscores(rest) {
        return None;
    }
    let clean: String = rest.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() || clean == "." {
        return None;
    }
    if clean
        .bytes()
        .any(|b| !(b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')))
    {
        return None;
    }
    let v: f64 = clean.parse().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(sign * v)
}

fn valid_go_decimal_underscores(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b[0] != b'_'
        && *b.last().unwrap() != b'_'
        && (1..b.len() - 1)
            .all(|i| b[i] != b'_' || (b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit()))
}

fn parse_go_hex_float(sign: f64, hex: &str) -> Option<f64> {
    let p_idx = hex.find(['p', 'P'])?;
    let mant_raw = &hex[..p_idx];
    let exp_raw = &hex[p_idx + 1..];
    if mant_raw.is_empty() || exp_raw.is_empty() {
        return None;
    }
    let mb = mant_raw.as_bytes();
    if mb[mb.len() - 1] == b'_' {
        return None;
    }
    for i in 0..mb.len() {
        if mb[i] == b'_' {
            let prev_ok = i == 0 || mb[i - 1].is_ascii_hexdigit();
            let next_ok = i + 1 < mb.len() && mb[i + 1].is_ascii_hexdigit();
            if !prev_ok || !next_ok {
                return None;
            }
        }
    }
    let (esign, erest) = if let Some(r) = exp_raw.strip_prefix('+') {
        (1i64, r)
    } else if let Some(r) = exp_raw.strip_prefix('-') {
        (-1i64, r)
    } else {
        (1i64, exp_raw)
    };
    if !valid_go_decimal_underscores(erest) {
        return None;
    }
    let mut exp_abs: i64 = 0;
    let mut any_exp_digit = false;
    for b in erest.bytes().filter(|&b| b != b'_') {
        if !b.is_ascii_digit() {
            return None;
        }
        any_exp_digit = true;
        exp_abs = exp_abs
            .saturating_mul(10)
            .saturating_add(i64::from(b - b'0'))
            .min(1_000_000);
    }
    if !any_exp_digit {
        return None;
    }
    let mclean: String = mant_raw.chars().filter(|&c| c != '_').collect();
    let (int_part, frac_part) = mclean.split_once('.').unwrap_or((mclean.as_str(), ""));
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    let (mut mant, mut bits, mut sticky, mut msb_exp) = (0u64, 0u32, false, esign * exp_abs);
    for (is_frac, part) in [(false, int_part), (true, frac_part)] {
        for b in part.bytes() {
            let d = hex_digit(b)?;
            for s in (0..4).rev() {
                let bit = u64::from((d >> s) & 1);
                if bits == 0 {
                    if is_frac {
                        msb_exp -= 1;
                    }
                    if bit != 0 {
                        (mant, bits) = (1, 1);
                    }
                } else {
                    if !is_frac {
                        msb_exp += 1;
                    }
                    if bits < 55 {
                        mant = (mant << 1) | bit;
                        bits += 1;
                    } else if bit != 0 {
                        sticky = true;
                    }
                }
            }
        }
    }
    let sign_bit = u64::from(sign.is_sign_negative()) << 63;
    if bits == 0 {
        return Some(f64::from_bits(sign_bit));
    }
    mant <<= 55 - bits;
    if msb_exp >= -1022 {
        let mut sig = mant >> 2;
        if (mant & 2) != 0 && ((mant & 1) != 0 || sticky || (sig & 1) != 0) {
            sig += 1;
            if sig == (1u64 << 53) {
                sig >>= 1;
                msb_exp += 1;
            }
        }
        if msb_exp > 1023 {
            return None;
        }
        Some(f64::from_bits(
            sign_bit | (((msb_exp + 1023) as u64) << 52) | (sig & ((1u64 << 52) - 1)),
        ))
    } else {
        let shift = -1022 - msb_exp;
        if shift > 53 {
            return Some(f64::from_bits(sign_bit));
        }
        let k = (2 + shift) as u32;
        let mut sig = mant >> k;
        let guard = (mant >> (k - 1)) & 1 != 0;
        let low = (mant & ((1u64 << (k - 1)) - 1)) != 0 || sticky;
        if guard && (low || (sig & 1) != 0) {
            sig += 1;
        }
        Some(f64::from_bits(sign_bit | sig))
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
