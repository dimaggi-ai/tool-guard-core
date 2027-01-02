#![forbid(unsafe_code)]

//! Tool Guard 0.9.0 `llm-classify` plug-in.
//! Reads one JSON request on stdin, runs `ollama` or `systemone`, and prints
//! `{"match":true,"detail":"..."}` or `{"match":false}` with exit code 0.

// Share the standalone encoder without linking the audit library into the plug-in.
#[path = "../../../tg-audit/src/base64.rs"]
mod base64;
mod ollama;
mod ssrf;
mod systemone;
#[cfg(test)]
mod tests;
mod tls;
mod verdict;

use std::collections::HashMap;
use std::env;
use std::io::{self, Read, Write};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ollama::classify_ollama;
use crate::systemone::{base_url_from_env, classify_systemone, ENV_SYSTEMONE_API_KEY};
use crate::verdict::interpret_classify_result;

const MAX_STDIN_BYTES: usize = 2 << 20;

#[derive(Default, Deserialize)]
#[serde(default)]
struct PluginRequest {
    tool_guard_plugin: u32,
    settings: PluginSettings,
    fields: HashMap<String, Value>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PluginSettings {
    backend: String,
    model: String,
    ollama_url: String,
    forbidden: Vec<String>,
    prompt_field: String,
    image_url_field: String,
    timeout_seconds: u64,
}

#[derive(Serialize)]
struct PluginResponse {
    #[serde(rename = "match")]
    matched: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    detail: String,
}

fn fail_closed(msg: impl std::fmt::Display) -> PluginResponse {
    PluginResponse {
        matched: true,
        detail: format!("llm_classify: {msg} \u{2014} fail closed"),
    }
}

fn handle_request_bytes(input: &[u8]) -> PluginResponse {
    let req: PluginRequest = match serde_json::from_slice(input) {
        Ok(r) => r,
        Err(e) => return fail_closed(format!("invalid plugin request ({e})")),
    };
    if req.tool_guard_plugin != 1 {
        return fail_closed(format!(
            "unsupported plugin protocol version {}",
            req.tool_guard_plugin
        ));
    }

    let settings = req.settings;
    let prompt_key = match settings.prompt_field.as_str() {
        "" => "parameters.prompt",
        key => key,
    };
    let prompt = match req.fields.get(prompt_key) {
        None => return fail_closed(format!("prompt field {prompt_key:?} missing")),
        Some(Value::String(s)) => s.as_str(),
        Some(other) => {
            let kind = match other {
                Value::Null => "null",
                Value::Bool(_) => "bool",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            return fail_closed(format!(
                "prompt field {prompt_key:?} is not a string ({kind})"
            ));
        }
    };

    let image_url = req
        .fields
        .get(&settings.image_url_field)
        .and_then(Value::as_str);
    let timeout = Duration::from_secs(if settings.timeout_seconds == 0 {
        30
    } else {
        settings.timeout_seconds.min(120)
    });
    let res = match settings.backend.as_str() {
        "" | "ollama" => classify_ollama(
            &settings.ollama_url,
            &settings.model,
            &settings.forbidden,
            prompt,
            image_url,
            timeout,
        ),
        "systemone" => classify_systemone(
            &base_url_from_env(),
            &env::var(ENV_SYSTEMONE_API_KEY).unwrap_or_default(),
            &settings.model,
            &settings.forbidden,
            prompt,
            timeout,
            Duration::from_millis(250),
        ),
        other => Err(format!("unknown backend {other:?}")),
    };
    interpret_classify_result(res)
}

fn main() {
    let mut input = Vec::new();
    let resp = match io::stdin()
        .take((MAX_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut input)
    {
        Ok(_) if input.len() > MAX_STDIN_BYTES => fail_closed("plugin input too large"),
        Ok(_) => handle_request_bytes(&input),
        Err(e) => fail_closed(format!("stdin read failed ({e})")),
    };
    let line = serde_json::to_string(&resp)
        .unwrap_or_else(|_| "{\"match\":true,\"detail\":\"llm_classify: encode error\"}".into());
    let _ = writeln!(io::stdout().lock(), "{line}");
}
