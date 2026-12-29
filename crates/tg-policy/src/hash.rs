//! Canonical policy JSON and policy set hashes.
//! Also provides canonical JSON string escaping (escape_html = false) for audit log fragments.

use crate::domain::*;
use sha2::{Digest, Sha256};

/// Escapes a string as Go encoding/json does (delegates to `tg_audit::go_json`).
pub fn write_go_json_string(out: &mut String, s: &str, escape_html: bool) {
    let mut buf = Vec::with_capacity(s.len() + 2);
    tg_audit::go_json::write_go_json_string(&mut buf, s, escape_html);
    out.push_str(std::str::from_utf8(&buf).unwrap());
}

/// Formats an f64 the way Go %v / strconv.FormatFloat(v, 'g', -1, 64) does
/// (delegates to `tg_audit::go_json`).
pub fn format_go_float(v: f64) -> String {
    tg_audit::go_json::format_go_g_f64(v)
}

/// Formats an f64 the way Go encoding/json does (delegates to `tg_audit::go_json`).
pub fn write_go_json_float(out: &mut String, v: f64) {
    let mut buf = Vec::with_capacity(32);
    if tg_audit::go_json::write_go_json_f64(&mut buf, v).is_ok() {
        out.push_str(std::str::from_utf8(&buf).unwrap());
    }
}

fn write_list<T>(out: &mut String, xs: &[T], mut f: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (i, x) in xs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        f(out, x);
    }
    out.push(']');
}

struct ObjWriter<'a> {
    out: &'a mut String,
    first: bool,
}

impl<'a> ObjWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        out.push('{');
        Self { out, first: true }
    }
    fn key(&mut self, k: &str) {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        write_go_json_string(self.out, k, true);
        self.out.push(':');
    }
    fn str_req(&mut self, k: &str, v: &str) {
        self.key(k);
        write_go_json_string(self.out, v, true);
    }
    fn str_opt(&mut self, k: &str, v: &str) {
        if !v.is_empty() {
            self.str_req(k, v);
        }
    }
    fn int_req(&mut self, k: &str, v: i64) {
        self.key(k);
        self.out.push_str(&v.to_string());
    }
    fn int_opt(&mut self, k: &str, v: i64) {
        if v != 0 {
            self.int_req(k, v);
        }
    }
    fn bool_opt(&mut self, k: &str, v: bool) {
        if v {
            self.key(k);
            self.out.push_str("true");
        }
    }
    fn str_slice_opt(&mut self, k: &str, vs: &[String]) {
        if !vs.is_empty() {
            self.key(k);
            write_str_slice(self.out, vs);
        }
    }
    fn int_slice_opt(&mut self, k: &str, vs: &[i64]) {
        if !vs.is_empty() {
            self.key(k);
            write_list(self.out, vs, |o, v| o.push_str(&v.to_string()));
        }
    }
    fn opt_obj<T>(&mut self, k: &str, v: &Option<T>, f: fn(&mut String, &T)) {
        if let Some(ref x) = v {
            self.key(k);
            f(self.out, x);
        }
    }
    fn finish(self) {
        self.out.push('}');
    }
}

fn write_str_slice(out: &mut String, vs: &[String]) {
    write_list(out, vs, |o, s| write_go_json_string(o, s, true));
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Float(f) => write_go_json_float(out, *f),
        Value::String(s) => write_go_json_string(out, s, true),
        Value::Array(xs) => write_list(out, xs, write_value),
        Value::Object(m) => {
            out.push('{');
            for (i, (k, val)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_go_json_string(out, k, true);
                out.push(':');
                write_value(out, val);
            }
            out.push('}');
        }
    }
}

fn write_scope(out: &mut String, s: &PolicyScope) {
    let mut w = ObjWriter::new(out);
    w.str_slice_opt("org_ids", &s.org_ids);
    w.str_slice_opt("agent_ids", &s.agent_ids);
    w.str_slice_opt("tool_names", &s.tool_names);
    w.str_slice_opt("tool_groups", &s.tool_groups);
    w.bool_opt("intentionally_global", s.intentionally_global);
    w.finish();
}

fn write_source_doc(out: &mut String, d: &SourceDocument) {
    let mut w = ObjWriter::new(out);
    w.str_req("document_id", &d.document_id);
    w.str_req("title", &d.title);
    w.str_opt("version", &d.version);
    w.str_opt("path", &d.path);
    w.str_opt("content_hash", &d.content_hash);
    if let Some(ref ts) = d.uploaded_at {
        w.str_req("uploaded_at", ts);
    }
    w.finish();
}

fn write_effect_config(out: &mut String, ec: &EffectConfig) {
    let mut w = ObjWriter::new(out);
    w.str_opt("severity", &ec.severity);
    w.str_opt("escalate_to", &ec.escalate_to);
    w.int_opt("timeout_minutes", ec.timeout_minutes);
    w.str_opt("suggested_response", &ec.suggested_response);
    w.finish();
}

fn write_citation(out: &mut String, c: &Citation) {
    let mut w = ObjWriter::new(out);
    w.str_req("document_id", &c.document_id);
    w.str_opt("document_title", &c.document_title);
    w.str_opt("section", &c.section);
    w.int_opt("page", c.page);
    w.int_opt("line", c.line);
    w.str_req("excerpt", &c.excerpt);
    w.finish();
}

fn write_path_classify(out: &mut String, p: &PathClassify) {
    let mut w = ObjWriter::new(out);
    w.str_req("field", &p.field);
    w.key("require");
    let mut r = ObjWriter::new(w.out);
    r.bool_opt("clean_first", p.require.clean_first);
    r.bool_opt("absolute_only", p.require.absolute_only);
    r.bool_opt("resolve_symlinks", p.require.resolve_symlinks);
    r.bool_opt("deny_on_resolve_failure", p.require.deny_on_resolve_failure);
    r.str_slice_opt(
        "denied_canonical_prefixes",
        &p.require.denied_canonical_prefixes,
    );
    r.str_slice_opt(
        "allowed_canonical_prefixes",
        &p.require.allowed_canonical_prefixes,
    );
    r.bool_opt("deny_shell_metas", p.require.deny_shell_metas);
    r.bool_opt("include_backslash", p.require.include_backslash);
    r.int_opt("max_path_length", p.require.max_path_length);
    r.finish();
    w.finish();
}

fn write_shell_classify(out: &mut String, s: &ShellClassify) {
    let mut w = ObjWriter::new(out);
    w.str_req("field", &s.field);
    w.key("require");
    let mut r = ObjWriter::new(w.out);
    r.str_slice_opt("argv0_allowlist", &s.require.argv0_allowlist);
    r.str_slice_opt("argv_deny_patterns", &s.require.argv_deny_patterns);
    r.int_opt("max_argc", s.require.max_argc);
    r.str_slice_opt("denied_argv_paths", &s.require.denied_argv_paths);
    r.bool_opt("resolve_symlinks", s.require.resolve_symlinks);
    r.str_opt("argv_env_pattern_deny", &s.require.argv_env_pattern_deny);
    r.finish();
    w.finish();
}

fn write_llm_classify(out: &mut String, l: &LlmClassify) {
    let mut w = ObjWriter::new(out);
    w.str_req("prompt_field", &l.prompt_field);
    w.str_opt("image_url_field", &l.image_url_field);
    w.key("forbidden");
    if l.forbidden.is_empty() {
        w.out.push_str("null");
    } else {
        write_str_slice(w.out, &l.forbidden);
    }
    w.str_opt("backend", &l.backend);
    w.str_opt("model", &l.model);
    w.str_opt("ollama_url", &l.ollama_url);
    w.int_opt("timeout_seconds", l.timeout_seconds);
    w.finish();
}

fn write_write_classify(out: &mut String, wc: &WriteClassify) {
    let mut w = ObjWriter::new(out);
    w.str_opt("path_field", &wc.path_field);
    w.str_opt("content_field", &wc.content_field);
    w.key("require");
    let mut r = ObjWriter::new(w.out);
    r.str_slice_opt("allowed_path_prefixes", &wc.require.allowed_path_prefixes);
    r.str_slice_opt("denied_path_prefixes", &wc.require.denied_path_prefixes);
    r.bool_opt("resolve_symlinks", wc.require.resolve_symlinks);
    r.int_opt("max_bytes", wc.require.max_bytes);
    r.str_slice_opt("denied_content_regex", &wc.require.denied_content_regex);
    r.finish();
    w.finish();
}

fn write_http_classify(out: &mut String, hc: &HttpClassify) {
    let mut w = ObjWriter::new(out);
    w.str_opt("url_field", &hc.url_field);
    w.str_opt("method_field", &hc.method_field);
    w.key("require");
    let mut r = ObjWriter::new(w.out);
    r.str_slice_opt("allowed_hosts", &hc.require.allowed_hosts);
    r.str_slice_opt("denied_hosts", &hc.require.denied_hosts);
    r.str_slice_opt("allowed_schemes", &hc.require.allowed_schemes);
    r.str_slice_opt("allowed_methods", &hc.require.allowed_methods);
    r.str_slice_opt("denied_methods", &hc.require.denied_methods);
    r.int_slice_opt("allowed_ports", &hc.require.allowed_ports);
    r.int_slice_opt("denied_ports", &hc.require.denied_ports);
    r.finish();
    w.finish();
}

pub(crate) fn write_condition(out: &mut String, c: &Condition) {
    let mut w = ObjWriter::new(out);
    if !c.and.is_empty() {
        w.key("and");
        write_list(w.out, &c.and, write_condition);
    }
    if !c.or.is_empty() {
        w.key("or");
        write_list(w.out, &c.or, write_condition);
    }
    if let Some(ref sub) = c.not {
        w.key("not");
        write_condition(w.out, sub);
    }
    w.str_opt("field", &c.field);
    w.str_opt("operator", &c.operator);
    if let Some(ref val) = c.value {
        if !matches!(val, Value::Null) {
            w.key("value");
            write_value(w.out, val);
        }
    }
    w.opt_obj("path_classify", &c.path_classify, write_path_classify);
    w.opt_obj("shell_classify", &c.shell_classify, write_shell_classify);
    if let Some(ref x) = c.plugin {
        w.key("plugin");
        w.out
            .push_str(&serde_json::to_string(x).expect("JSON plugin fields"));
    }
    w.opt_obj("llm_classify", &c.llm_classify, write_llm_classify);
    w.opt_obj("write_classify", &c.write_classify, write_write_classify);
    w.opt_obj("http_classify", &c.http_classify, write_http_classify);
    w.finish();
}

fn write_rule(out: &mut String, r: &Rule) {
    let mut w = ObjWriter::new(out);
    w.str_req("rule_id", &r.rule_id);
    w.str_req("name", &r.name);
    w.str_opt("description", &r.description);
    w.str_req("rule_type", &r.rule_type);
    if let Some(en) = r.enabled {
        w.key("enabled");
        w.out.push_str(if en { "true" } else { "false" });
    }
    w.key("conditions");
    write_condition(w.out, &r.conditions);
    w.str_req("effect", &r.effect);
    // In Go encoding/json, omitempty on a non-pointer struct value does not omit it.
    w.key("effect_config");
    write_effect_config(w.out, &r.effect_config);
    w.key("citation");
    write_citation(w.out, &r.citation);
    w.int_opt("priority", r.priority);
    w.finish();
}

pub fn marshal_policy_go_json(p: &Policy) -> String {
    let mut out = String::with_capacity(512);
    let mut w = ObjWriter::new(&mut out);
    w.int_req("schema_version", p.schema_version);
    w.str_req("policy_id", &p.policy_id);
    w.str_req("org_id", &p.org_id);
    w.str_req("name", &p.name);
    w.str_req("description", &p.description);
    w.int_req("version", p.version);
    w.int_opt("priority", p.priority);
    w.str_req("status", p.status.as_str());
    w.str_req("mode", p.mode.as_str());
    w.key("scope");
    write_scope(w.out, &p.scope);
    if !p.source_documents.is_empty() {
        w.key("source_documents");
        write_list(w.out, &p.source_documents, write_source_doc);
    }
    w.key("rules");
    if !p.rules_explicit && p.rules.is_empty() {
        w.out.push_str("null");
    } else {
        write_list(w.out, &p.rules, write_rule);
    }
    if !p.compliance.is_empty() {
        w.key("compliance");
        w.out.push('{');
        for (i, (k, vs)) in p.compliance.iter().enumerate() {
            if i > 0 {
                w.out.push(',');
            }
            write_go_json_string(w.out, k, true);
            w.out.push(':');
            write_str_slice(w.out, vs);
        }
        w.out.push('}');
    }
    w.str_req("created_by", &p.created_by);
    w.str_opt("approved_by", &p.approved_by);
    let zero_ts = "0001-01-01T00:00:00Z";
    w.str_req(
        "created_at",
        if p.created_at.is_empty() {
            zero_ts
        } else {
            &p.created_at
        },
    );
    w.str_req(
        "updated_at",
        if p.updated_at.is_empty() {
            zero_ts
        } else {
            &p.updated_at
        },
    );
    if let Some(ref ts) = p.approved_at {
        w.str_req("approved_at", ts);
    }
    if !p.lists.is_empty() {
        w.key("lists");
        w.out
            .push_str(&serde_json::to_string(&p.lists).expect("string lists"));
    }
    if !p.patterns.is_empty() {
        w.key("patterns");
        w.out
            .push_str(&serde_json::to_string(&p.patterns).expect("string patterns"));
    }
    if !p.tests.is_empty() {
        w.key("tests");
        w.out
            .push_str(&serde_json::to_string(&p.tests).expect("JSON test calls"));
    }
    w.finish();
    out
}

/// Computes the exact 0.8.1 PolicySetHash ("sha256:<64 hex chars>").
pub fn policy_set_hash(policies: &[Policy]) -> String {
    let mut encoded: Vec<String> = policies.iter().map(marshal_policy_go_json).collect();
    encoded.sort();
    let mut set_json =
        String::with_capacity(encoded.iter().map(|s| s.len() + 1).sum::<usize>() + 2);
    write_list(&mut set_json, &encoded, |o, item| o.push_str(item));
    let sum = Sha256::digest(set_json.as_bytes());
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in sum {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Builds the canonical v2 citation JSON string (SetEscapeHTML(false)).
pub fn canonical_citation_json(c: &Citation) -> String {
    let mut out = String::with_capacity(128);
    let mut kv = |sep: &str, k: &str, v: &str| {
        out.push_str(sep);
        out.push_str(k);
        write_go_json_string(&mut out, v, false);
    };
    kv("{", "\"document_id\":", &c.document_id);
    kv(",", "\"document_title\":", &c.document_title);
    kv(",", "\"section\":", &c.section);
    out.push_str(&format!(
        ",\"page\":{},\"line\":{},\"excerpt\":",
        c.page, c.line
    ));
    write_go_json_string(&mut out, &c.excerpt, false);
    out.push('}');
    out
}

/// Builds log_head, log_mid, and log_citation for a rule.
pub fn rule_log_fragments(p: &Policy, r: &Rule) -> (String, String, String) {
    let cit = canonical_citation_json(&r.citation);
    let esc = |s: &str| {
        let mut b = String::new();
        write_go_json_string(&mut b, s, false);
        b
    };
    let head = format!(
        "{{\"rule_id\":{},\"rule_name\":{},\"policy_id\":{},\"policy_version\":{},\"matched\":",
        esc(&r.rule_id),
        esc(&r.name),
        esc(&p.policy_id),
        p.version
    );
    let mid = format!(
        ",\"effect\":{},\"severity\":{},\"citation\":{cit},\"details\":\"",
        esc(&r.effect),
        esc(&r.effect_config.severity)
    );
    (head, mid, cit)
}
