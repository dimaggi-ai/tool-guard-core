//! Shared classification verdict normalization, confidence floor, reasoning
//! sanitization, and detail formatting.

use crate::{fail_closed, PluginResponse};
use serde::Deserialize;

const MIN_CONFIDENCE: f64 = 0.6;
const MAX_REASONING_LEN: usize = 240;
const MAX_CLASSIFY_ERR_LEN: usize = 240;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ClassifyResult {
    pub category: String,
    pub confidence: f64,
    pub reasoning: String,
}

/// Lower case letter by letter, as in the policy loader.
pub fn lower(s: &str) -> String {
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

pub fn norm_label(s: &str) -> String {
    lower(s.trim())
}

/// Maps a model's label and confidence to the verdict category acted on by the engine.
pub fn verdict(label: &str, conf: f64, forbidden: &[String], extra: &[&str]) -> String {
    let mut c = norm_label(label);
    if c != "safe" && !forbidden.iter().any(|l| lower(l) == c) && !extra.contains(&c.as_str()) {
        c = "unknown_label".to_string();
    }
    if conf.is_nan() || conf < MIN_CONFIDENCE {
        c = "ambiguous".to_string();
    }
    c
}

/// Bounds model free-text reasoning to 240 bytes and strips control chars and angle brackets.
pub fn cap_reasoning(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if matches!(ch, '<' | '>') || (ch < ' ' && ch != '\t') {
            continue;
        }
        out.push(ch);
        if out.len() >= MAX_REASONING_LEN {
            break;
        }
    }
    out
}

fn bounded_err(msg: &str) -> String {
    if msg.len() <= MAX_CLASSIFY_ERR_LEN {
        return msg.to_string();
    }
    let mut end = MAX_CLASSIFY_ERR_LEN;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\u{2026}", &msg[..end])
}

pub fn interpret_classify_result(res: Result<ClassifyResult, String>) -> PluginResponse {
    let r = match res {
        Ok(r) => r,
        Err(err) => return fail_closed(bounded_err(&err)),
    };
    if r.category == "safe" {
        return PluginResponse {
            matched: false,
            detail: String::new(),
        };
    }
    let mut detail = format!(
        "llm_classify: category={} confidence={:.2}",
        r.category, r.confidence
    );
    if !r.reasoning.is_empty() {
        detail.push_str(" reason=");
        detail.push_str(&r.reasoning);
    }
    PluginResponse {
        matched: true,
        detail,
    }
}
