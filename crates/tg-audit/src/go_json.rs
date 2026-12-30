use serde_json::value::RawValue;

use crate::error::Error;
use crate::time::Timestamp;
use crate::trace::{Citation, DeepEvalRecord, RuleResult, Trace};

const MAX_NESTING_DEPTH: usize = 10_000;

/// Encodes a Rust string with the exact escaping rules of Go 1.26 encoding/json.
pub fn write_go_json_string(out: &mut Vec<u8>, s: &str, escape_html: bool) {
    out.push(b'"');
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        let esc: Option<&[u8]> = match ch {
            '"' => Some(b"\\\""),
            '\\' => Some(b"\\\\"),
            '\x08' => Some(b"\\b"),
            '\x09' => Some(b"\\t"),
            '\x0a' => Some(b"\\n"),
            '\x0c' => Some(b"\\f"),
            '\x0d' => Some(b"\\r"),
            '<' if escape_html => Some(b"\\u003c"),
            '>' if escape_html => Some(b"\\u003e"),
            '&' if escape_html => Some(b"\\u0026"),
            '\u{2028}' => Some(b"\\u2028"),
            '\u{2029}' => Some(b"\\u2029"),
            c if (c as u32) < 0x20 => None,
            _ => continue,
        };
        if start < idx {
            out.extend_from_slice(&s.as_bytes()[start..idx]);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            let b = ch as u8;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ]);
        }
        start = idx + ch.len_utf8();
    }
    if start < s.len() {
        out.extend_from_slice(&s.as_bytes()[start..]);
    }
    out.push(b'"');
}

fn split_zmij(abs: f64) -> (String, i32) {
    // serde_json uses zmij (shortest round-trip with round-half-to-even, matching Go Ryū).
    let raw = serde_json::to_string(&abs).unwrap_or_default();
    let (mant, exp_i) = raw
        .split_once('e')
        .map(|(m, e)| (m, e.parse::<i32>().unwrap_or(0)))
        .unwrap_or((raw.as_str(), 0));
    let (int_p, frac_p) = mant.split_once('.').unwrap_or((mant, ""));
    let mut digits = String::with_capacity(mant.len());
    let mut exp10 = exp_i;
    if int_p != "0" {
        digits.push_str(int_p);
        digits.push_str(frac_p);
        exp10 += int_p.len() as i32 - 1;
    } else {
        let mut lead = 0i32;
        for b in frac_p.bytes() {
            if b == b'0' && digits.is_empty() {
                lead += 1;
            } else {
                digits.push(b as char);
            }
        }
        exp10 -= lead + 1;
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    (digits, exp10)
}

fn push_go_float(out: &mut String, v: f64, sci_mode: bool, pad_exp: bool) {
    let (digits, exp10) = split_zmij(v.abs());
    if v.is_sign_negative() {
        out.push('-');
    }
    if sci_mode {
        out.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exp10 >= 0 { '+' } else { '-' });
        let aexp = exp10.unsigned_abs();
        if pad_exp && aexp < 10 {
            out.push('0');
        }
        out.push_str(&aexp.to_string());
    } else if exp10 < 0 {
        out.push_str("0.");
        for _ in 0..(-exp10 - 1) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let int_len = (exp10 + 1) as usize;
        if int_len >= digits.len() {
            out.push_str(&digits);
            for _ in 0..(int_len - digits.len()) {
                out.push('0');
            }
        } else {
            out.push_str(&digits[..int_len]);
            out.push('.');
            out.push_str(&digits[int_len..]);
        }
    }
}

/// Encodes an f64 with the exact formatting rules of Go encoding/json floatEncoder.
pub fn write_go_json_f64(out: &mut Vec<u8>, v: f64) -> Result<(), Error> {
    if !v.is_finite() {
        return Err(Error::Json(format!("json: unsupported value: {v}")));
    }
    if v == 0.0 {
        out.extend_from_slice(if v.is_sign_negative() { b"-0" } else { b"0" });
        return Ok(());
    }
    let mut s = String::with_capacity(32);
    push_go_float(&mut s, v, !(1e-6..1e21).contains(&v.abs()), false);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Formats an f64 like Go `%v` / `strconv.FormatFloat(v, 'g', -1, 64)`.
pub fn format_go_g_f64(v: f64) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() { "-Inf" } else { "+Inf" }.into();
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let abs = v.abs();
    let mut s = String::with_capacity(32);
    push_go_float(&mut s, v, !(1e-4..1e6).contains(&abs), true);
    s
}

/// Decodes standard base64 matching Go encoding/base64.StdEncoding (ignores CR/LF).
fn decode_base64_std(s: &str) -> Result<Vec<u8>, Error> {
    let clean: Vec<_> = s.bytes().filter(|b| !matches!(b, b'\r' | b'\n')).collect();
    let (blocks, tail) = clean.as_chunks::<4>();
    if !tail.is_empty() {
        return Err(Error::Json("illegal base64 data length".into()));
    }
    let mut out = Vec::with_capacity(blocks.len() * 3);
    for (index, &[a, b, c, d]) in blocks.iter().enumerate() {
        let a = b64_val(a)?;
        let b = b64_val(b)?;
        out.push((a << 2) | (b >> 4));
        if d == b'=' && index + 1 != blocks.len() {
            return Err(Error::Json("illegal base64 padding".into()));
        }
        if c == b'=' && d == b'=' {
            break;
        }
        let c = b64_val(c)?;
        out.push((b << 4) | (c >> 2));
        if d != b'=' {
            out.push((c << 6) | b64_val(d)?);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, Error> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Error::Json(format!("illegal base64 byte 0x{b:02x}"))),
    }
}

/// Minimal view decoded during export filtering.
#[derive(Debug, Default)]
pub(crate) struct ExportView {
    pub timestamp: Timestamp,
    pub action_taken: String,
    pub policy_ids: Vec<String>,
}

/// Parses a JSON line into Trace using Go encoding/json semantics:
/// case-folded struct field matching, null as no-op, -0 preserved, lone surrogates
/// and invalid UTF-8 inside strings replaced with U+FFFD, unknown fields validated and skipped.
pub fn parse_trace_go_json(raw: &[u8]) -> Result<Trace, Error> {
    Parser::new(raw, false).decode(Parser::parse_trace_object)
}

pub fn parse_trace_go_json_strict(raw: &[u8]) -> Result<Trace, Error> {
    Parser::new(raw, true).decode(Parser::parse_trace_object)
}

pub(crate) fn parse_export_view_go_json(raw: &[u8]) -> Result<ExportView, Error> {
    Parser::new(raw, true).decode(Parser::parse_export_view_object)
}

struct Parser<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: usize,
    strict_unique_keys: bool,
}

impl<'a> Parser<'a> {
    fn new(buf: &'a [u8], strict_unique_keys: bool) -> Self {
        Self {
            buf,
            pos: 0,
            depth: 0,
            strict_unique_keys,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn decode<T: Default>(
        mut self,
        read: fn(&mut Self, &mut T) -> Result<(), Error>,
    ) -> Result<T, Error> {
        let mut value = T::default();
        if !self.try_null() {
            read(&mut self, &mut value)?;
        }
        self.skip_ws();
        if self.pos != self.buf.len() {
            return Err(Error::Json(format!(
                "invalid character '{}' after top-level value",
                self.buf[self.pos] as char
            )));
        }
        Ok(value)
    }

    fn enter(&mut self) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            return Err(Error::Json("exceeded max depth".to_string()));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn try_null(&mut self) -> bool {
        self.skip_ws();
        if self.buf[self.pos..].starts_with(b"null") {
            self.pos += 4;
            true
        } else {
            false
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), Error> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(Error::Json(format!(
                "unexpected byte 0x{b:02x}, expected '{}'",
                expected as char
            ))),
            None => Err(Error::Json("unexpected end of JSON input".to_string())),
        }
    }

    fn parse_string(&mut self) -> Result<String, Error> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.buf.len() {
            let b = self.buf[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.buf.len() {
                    return Err(Error::Json("unexpected end of string escape".to_string()));
                }
                let esc = self.buf[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => out.push(self.unicode_escape()?),
                    _ => return Err(Error::Json(format!("invalid escape character 0x{esc:02x}"))),
                }
            } else if b < 0x20 {
                return Err(Error::Json(format!(
                    "invalid control character 0x{b:02x} in string literal"
                )));
            } else {
                let start = self.pos;
                while matches!(self.peek(), Some(c) if c >= 0x20 && c != b'"' && c != b'\\') {
                    self.pos += 1;
                }
                // Go consumes just one byte per invalid UTF-8 sequence.
                for part in self.buf[start..self.pos].utf8_chunks() {
                    out.push_str(part.valid());
                    out.extend(std::iter::repeat_n(
                        char::REPLACEMENT_CHARACTER,
                        part.invalid().len(),
                    ));
                }
            }
        }
        Err(Error::Json("unexpected end of JSON string".to_string()))
    }

    fn unicode_escape(&mut self) -> Result<char, Error> {
        let high = self.parse_hex4()?;
        if (0xd800..=0xdbff).contains(&high) && self.buf[self.pos..].starts_with(b"\\u") {
            let next = self.pos;
            self.pos += 2;
            let low = self.parse_hex4()?;
            if (0xdc00..=0xdfff).contains(&low) {
                let code = 0x10000 + ((high as u32 - 0xd800) << 10) + (low as u32 - 0xdc00);
                return Ok(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            self.pos = next;
        }
        Ok(char::from_u32(high.into()).unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    fn parse_hex4(&mut self) -> Result<u16, Error> {
        if self.pos + 4 > self.buf.len() {
            return Err(Error::Json("truncated \\uXXXX escape".to_string()));
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let b = self.buf[self.pos + i];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(Error::Json(format!("invalid hex digit 0x{b:02x}"))),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn scan_number_slice(&mut self) -> Result<&'a str, Error> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(Error::Json("invalid number".to_string())),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::Json("invalid number fraction".to_string()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::Json("invalid number exponent".to_string()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        // Only ASCII bytes were accepted.
        std::str::from_utf8(&self.buf[start..self.pos])
            .map_err(|_| Error::Json("invalid number".into()))
    }

    fn parse_f64_into(&mut self, target: &mut f64) -> Result<(), Error> {
        if self.try_null() {
            return Ok(());
        }
        let s = self.scan_number_slice()?;
        let v: f64 = s
            .parse()
            .map_err(|_| Error::Json(format!("invalid float64 {s:?}")))?;
        if !v.is_finite() {
            return Err(Error::Json(format!("float64 overflow {s:?}")));
        }
        *target = v;
        Ok(())
    }

    fn parse_i64_into(&mut self, target: &mut i64) -> Result<(), Error> {
        if self.try_null() {
            return Ok(());
        }
        let s = self.scan_number_slice()?;
        if s.contains('.') || s.contains('e') || s.contains('E') {
            return Err(Error::Json(format!(
                "cannot unmarshal float {s:?} into int"
            )));
        }
        let v: i64 = s
            .parse()
            .map_err(|_| Error::Json(format!("integer overflow {s:?}")))?;
        *target = v;
        Ok(())
    }

    fn parse_bool_into(&mut self, target: &mut bool) -> Result<(), Error> {
        if self.try_null() {
            return Ok(());
        }
        self.skip_ws();
        if self.buf[self.pos..].starts_with(b"true") {
            self.pos += 4;
            *target = true;
            Ok(())
        } else if self.buf[self.pos..].starts_with(b"false") {
            self.pos += 5;
            *target = false;
            Ok(())
        } else {
            Err(Error::Json("expected boolean".to_string()))
        }
    }

    fn parse_string_into(&mut self, target: &mut String) -> Result<(), Error> {
        if self.try_null() {
            return Ok(());
        }
        *target = self.parse_string()?;
        Ok(())
    }

    fn parse_opt_string_into(&mut self, target: &mut Option<String>) -> Result<(), Error> {
        if self.try_null() {
            *target = None;
            return Ok(());
        }
        *target = Some(self.parse_string()?);
        Ok(())
    }

    fn parse_timestamp_into(&mut self, target: &mut Timestamp) -> Result<(), Error> {
        if self.try_null() {
            return Ok(());
        }
        let s = self.parse_string()?;
        *target = Timestamp::parse_rfc3339(&s)?;
        Ok(())
    }

    fn parse_opt_timestamp_into(&mut self, target: &mut Option<Timestamp>) -> Result<(), Error> {
        if self.try_null() {
            *target = None;
            return Ok(());
        }
        let s = self.parse_string()?;
        *target = Some(Timestamp::parse_rfc3339(&s)?);
        Ok(())
    }

    fn parse_bytes_into(&mut self, target: &mut Option<Vec<u8>>) -> Result<(), Error> {
        if self.try_null() {
            *target = None;
            return Ok(());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let s = self.parse_string()?;
                let decoded = decode_base64_std(&s)?;
                *target = Some(decoded);
                Ok(())
            }
            Some(b'[') => {
                let mut bytes = Vec::new();
                self.parse_array("byte array", |p| {
                    let mut n = 0;
                    p.parse_i64_into(&mut n)?;
                    bytes.push(
                        u8::try_from(n)
                            .map_err(|_| Error::Json(format!("byte value out of range: {n}")))?,
                    );
                    Ok(())
                })?;
                *target = Some(bytes);
                Ok(())
            }
            _ => Err(Error::Json(
                "expected base64 string or byte array".to_string(),
            )),
        }
    }

    fn parse_raw_value_into(&mut self, target: &mut Option<Box<RawValue>>) -> Result<(), Error> {
        self.skip_ws();
        let start = self.pos;
        if self.try_null() {
            *target = None;
            return Ok(());
        }
        self.skip_value()?;
        let raw_slice = &self.buf[start..self.pos];
        if let Ok(s) = std::str::from_utf8(raw_slice) {
            if let Ok(rv) = RawValue::from_string(s.to_string()) {
                *target = Some(rv);
            }
        }
        Ok(())
    }

    fn skip_value(&mut self) -> Result<(), Error> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                let prev = self.strict_unique_keys;
                self.strict_unique_keys = false;
                let res = self.parse_object(|p, _| p.skip_value());
                self.strict_unique_keys = prev;
                res
            }
            Some(b'[') => self.parse_array("array", Self::skip_value),
            Some(b't') if self.buf[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.buf[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.buf[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                let _ = self.scan_number_slice()?;
                Ok(())
            }
            Some(b) => Err(Error::Json(format!("invalid character 0x{b:02x}"))),
            None => Err(Error::Json("unexpected end of JSON input".to_string())),
        }
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), Error>
    where
        F: FnMut(&mut Self, &str) -> Result<(), Error>,
    {
        self.enter()?;
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.leave();
            return Ok(());
        }
        let mut seen: Option<std::collections::HashSet<String>> =
            self.strict_unique_keys.then(std::collections::HashSet::new);
        loop {
            // Go folds two non-ASCII letters onto ASCII struct keys.
            let mut key = self.parse_string()?;
            key.make_ascii_lowercase();
            if !key.is_ascii() {
                key = key.replace('\u{212a}', "k").replace('\u{017f}', "s");
            }
            if let Some(ref mut set) = seen {
                if !set.insert(key.clone()) {
                    return Err(Error::Json(format!("duplicate folded key {key:?}")));
                }
            }
            self.expect_byte(b':')?;
            on_field(self, &key)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.leave();
                    return Ok(());
                }
                _ => return Err(Error::Json("expected ',' or '}' in object".to_string())),
            }
        }
    }

    fn parse_citation_into(&mut self, target: &mut Citation) -> Result<(), Error> {
        if self.try_null() {
            return Ok(());
        }
        self.parse_object(|p, key| match key {
            "document_id" => p.parse_string_into(&mut target.document_id),
            "document_title" => p.parse_string_into(&mut target.document_title),
            "section" => p.parse_string_into(&mut target.section),
            "page" => p.parse_i64_into(&mut target.page),
            "line" => p.parse_i64_into(&mut target.line),
            "excerpt" => p.parse_string_into(&mut target.excerpt),
            _ => p.skip_value(),
        })
    }

    fn parse_opt_citation_into(&mut self, target: &mut Option<Citation>) -> Result<(), Error> {
        if self.try_null() {
            *target = None;
            return Ok(());
        }
        let cit = target.get_or_insert_with(Citation::default);
        self.parse_citation_into(cit)
    }

    fn parse_rule_result(&mut self) -> Result<RuleResult, Error> {
        let mut r = RuleResult::default();
        if self.try_null() {
            return Ok(r);
        }
        self.parse_object(|p, key| match key {
            "rule_id" => p.parse_string_into(&mut r.rule_id),
            "rule_name" => p.parse_string_into(&mut r.rule_name),
            "policy_id" => p.parse_string_into(&mut r.policy_id),
            "policy_version" => p.parse_i64_into(&mut r.policy_version),
            "matched" => p.parse_bool_into(&mut r.matched),
            "effect" => p.parse_string_into(&mut r.effect),
            "severity" => p.parse_string_into(&mut r.severity),
            "citation" => p.parse_citation_into(&mut r.citation),
            "details" => p.parse_string_into(&mut r.details),
            _ => p.skip_value(),
        })?;
        Ok(r)
    }

    fn parse_rule_results_vec(&mut self) -> Result<Option<Vec<RuleResult>>, Error> {
        if self.try_null() {
            return Ok(None);
        }
        let mut rules = Vec::new();
        self.parse_array("rule_results", |p| {
            rules.push(p.parse_rule_result()?);
            Ok(())
        })?;
        Ok(Some(rules))
    }

    fn parse_array(
        &mut self,
        name: &str,
        mut item: impl FnMut(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.enter()?;
        self.expect_byte(b'[')?;
        self.skip_ws();
        if self.peek() != Some(b']') {
            loop {
                item(self)?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => break,
                    _ => return Err(Error::Json(format!("expected ',' or ']' in {name}"))),
                }
            }
        }
        self.pos += 1;
        self.leave();
        Ok(())
    }

    fn parse_opt_deep_eval_into(
        &mut self,
        target: &mut Option<DeepEvalRecord>,
    ) -> Result<(), Error> {
        if self.try_null() {
            *target = None;
            return Ok(());
        }
        let de = target.get_or_insert_with(DeepEvalRecord::default);
        self.parse_object(|p, key| match key {
            "status" => p.parse_string_into(&mut de.status),
            "model" => p.parse_string_into(&mut de.model),
            "prompt_template_version" => p.parse_string_into(&mut de.prompt_template_version),
            "prompt_sha256" => p.parse_string_into(&mut de.prompt_sha256),
            "confidence_threshold" => p.parse_f64_into(&mut de.confidence_threshold),
            "reported_confidence" => p.parse_f64_into(&mut de.reported_confidence),
            "decision" => p.parse_string_into(&mut de.decision),
            "reasoning" => p.parse_string_into(&mut de.reasoning),
            "tokens_in" => p.parse_i64_into(&mut de.tokens_in),
            "tokens_out" => p.parse_i64_into(&mut de.tokens_out),
            "elapsed_ms" => p.parse_i64_into(&mut de.elapsed_ms),
            "error_class" => p.parse_string_into(&mut de.error_class),
            "fail_mode_applied" => p.parse_string_into(&mut de.fail_mode_applied),
            "downgrade_applied" => p.parse_bool_into(&mut de.downgrade_applied),
            "fail_closed_triggered" => p.parse_bool_into(&mut de.fail_closed_triggered),
            "temperature" => p.parse_f64_into(&mut de.temperature),
            _ => p.skip_value(),
        })
    }

    fn parse_trace_object(&mut self, t: &mut Trace) -> Result<(), Error> {
        self.parse_object(|p, key| match key {
            "trace_id" => p.parse_string_into(&mut t.trace_id),
            "timestamp" => p.parse_timestamp_into(&mut t.timestamp),
            "org_id" => p.parse_string_into(&mut t.org_id),
            "envelope_id" => p.parse_string_into(&mut t.envelope_id),
            "agent_id" => p.parse_string_into(&mut t.agent_id),
            "agent_version" => p.parse_string_into(&mut t.agent_version),
            "session_id" => p.parse_string_into(&mut t.session_id),
            "turn_number" => p.parse_i64_into(&mut t.turn_number),
            "tool_name" => p.parse_string_into(&mut t.tool_name),
            "tool_group" => p.parse_string_into(&mut t.tool_group),
            "amount" => p.parse_f64_into(&mut t.amount),
            "amount_parse_status" => p.parse_string_into(&mut t.amount_parse_status),
            "decision" => p.parse_string_into(&mut t.decision),
            "action_taken" => p.parse_string_into(&mut t.action_taken),
            "decision_reason" => p.parse_string_into(&mut t.decision_reason),
            "mode" => p.parse_string_into(&mut t.mode),
            "policies_matched" => p.parse_i64_into(&mut t.policies_matched),
            "rules_evaluated" => p.parse_i64_into(&mut t.rules_evaluated),
            "rules_triggered" => p.parse_i64_into(&mut t.rules_triggered),
            "rule_results" => {
                t.rule_results = p.parse_rule_results_vec()?;
                Ok(())
            }
            "applied_rule_results" => {
                t.applied_rule_results = p.parse_rule_results_vec()?.unwrap_or_default();
                Ok(())
            }
            "primary_citation" => p.parse_opt_citation_into(&mut t.primary_citation),
            "applied_primary_citation" => {
                p.parse_opt_citation_into(&mut t.applied_primary_citation)
            }
            "suggested_response" => p.parse_string_into(&mut t.suggested_response),
            "is_near_miss" => p.parse_bool_into(&mut t.is_near_miss),
            "escalation_id" => p.parse_opt_string_into(&mut t.escalation_id),
            "escalated_to" => p.parse_string_into(&mut t.escalated_to),
            "escalated_at" => p.parse_opt_timestamp_into(&mut t.escalated_at),
            "resolved_at" => p.parse_opt_timestamp_into(&mut t.resolved_at),
            "resolution" => p.parse_string_into(&mut t.resolution),
            "_canonical_v" => p.parse_string_into(&mut t.canonical_version),
            "trace_hash" => p.parse_string_into(&mut t.trace_hash),
            "previous_trace_hash" => p.parse_string_into(&mut t.previous_trace_hash),
            "signed_by" => p.parse_string_into(&mut t.signed_by),
            "engine_version" => p.parse_string_into(&mut t.engine_version),
            "policy_set_hash" => p.parse_string_into(&mut t.policy_set_hash),
            "schema_version" => p.parse_string_into(&mut t.schema_version),
            "parameters_redacted" => p.parse_bytes_into(&mut t.parameters_redacted),
            "context_snapshot" => p.parse_raw_value_into(&mut t.context_snapshot),
            "evaluation_duration_ms" => p.parse_f64_into(&mut t.evaluation_duration_ms),
            "agent_tokens_in" => p.parse_i64_into(&mut t.agent_tokens_in),
            "agent_tokens_out" => p.parse_i64_into(&mut t.agent_tokens_out),
            "agent_llm_cost_usd" => p.parse_f64_into(&mut t.agent_llm_cost_usd),
            "deep_eval_result" => p.parse_opt_deep_eval_into(&mut t.deep_eval_result),
            _ => p.skip_value(),
        })
    }

    fn parse_export_view_object(&mut self, v: &mut ExportView) -> Result<(), Error> {
        self.parse_object(|p, key| match key {
            "timestamp" => p.parse_timestamp_into(&mut v.timestamp),
            "action_taken" => p.parse_string_into(&mut v.action_taken),
            "rule_results" => {
                v.policy_ids.clear();
                if p.try_null() {
                    return Ok(());
                }
                p.parse_array("rule_results", |p| {
                    let mut pid = String::new();
                    if !p.try_null() {
                        p.parse_object(|p, key| match key {
                            "policy_id" => p.parse_string_into(&mut pid),
                            _ => p.skip_value(),
                        })?;
                    }
                    v.policy_ids.push(pid);
                    Ok(())
                })
            }
            _ => p.skip_value(),
        })
    }
}
