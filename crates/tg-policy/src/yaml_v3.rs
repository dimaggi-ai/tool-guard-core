//! Scalar resolution, tags, merges and aliases
//! on top of saphyr-parser.

use crate::hash::format_go_float;
use crate::Error;
use base64::Engine as _;
use saphyr_parser::{Event, Parser, ScalarStyle, Span, SpannedEventReceiver, Tag};
use std::collections::{HashMap, HashSet};

const LONG_TAG_PREFIX: &str = "tag:yaml.org,2002:";
const NULL_TAG: &str = "!!null";
const BOOL_TAG: &str = "!!bool";
const STR_TAG: &str = "!!str";
const INT_TAG: &str = "!!int";
const FLOAT_TAG: &str = "!!float";
const TIMESTAMP_TAG: &str = "!!timestamp";
const SEQ_TAG: &str = "!!seq";
const MAP_TAG: &str = "!!map";
const BINARY_TAG: &str = "!!binary";
const MERGE_TAG: &str = "!!merge";

/// Raw YAML AST preserving style, explicit tag, anchors, and aliases.
#[derive(Debug, Clone)]
enum RawNode {
    Scalar {
        value: String,
        style: ScalarStyle,
        tag: String,
    },
    Sequence {
        items: Vec<(usize, RawNode)>,
        tag: String,
    },
    Mapping {
        pairs: Vec<(RawNode, usize, RawNode)>,
        tag: String,
    },
    Alias(usize),
}

/// Resolved YAML value matching Go yaml.v3's `any` (before json.Marshal).
#[derive(Debug, Clone)]
pub enum YamlVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    String(String),
    /// Go time.Time with RFC3339Nano JSON representation and Go time.Time.String() representation.
    /// `json_err` is true when Go time.Parse succeeds (e.g. tz hour >= 24) but time.Time.MarshalJSON fails.
    Timestamp {
        json: String,
        go_string: String,
        json_err: bool,
    },
    Seq(Vec<YamlVal>),
    Map(Vec<(String, YamlVal)>),
}

/// Hashable key equality matching yaml.v3's unique-key check in `mapping()`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum KeyVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    FloatBits(u64),
    String(String),
    Timestamp(String),
}

impl YamlVal {
    fn as_key(&self) -> Result<KeyVal, Error> {
        match self {
            YamlVal::Null => Ok(KeyVal::Null),
            YamlVal::Bool(b) => Ok(KeyVal::Bool(*b)),
            YamlVal::Int(i) => Ok(KeyVal::Int(*i)),
            YamlVal::Uint(u) => Ok(KeyVal::Uint(*u)),
            YamlVal::Float(f) => Ok(KeyVal::FloatBits(f.to_bits())),
            YamlVal::String(s) => Ok(KeyVal::String(s.clone())),
            YamlVal::Timestamp { json, .. } => Ok(KeyVal::Timestamp(json.clone())),
            YamlVal::Seq(_) | YamlVal::Map(_) => Err(Error::new("invalid map key: collection")),
        }
    }

    /// Normalize non-string mapping keys before decoding the policy.
    fn go_sprint(&self) -> String {
        match self {
            YamlVal::Null => "<nil>".to_string(),
            YamlVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            YamlVal::Int(i) => i.to_string(),
            YamlVal::Uint(u) => u.to_string(),
            YamlVal::Float(f) => format_go_float(*f),
            YamlVal::String(s) => s.clone(),
            YamlVal::Timestamp { go_string, .. } => go_string.clone(),
            YamlVal::Seq(_) | YamlVal::Map(_) => String::new(),
        }
    }
}

fn tag_to_string(tag: Option<std::borrow::Cow<'_, Tag>>) -> String {
    match tag {
        None => String::new(),
        Some(t) => {
            if t.handle == "tag:yaml.org,2002:" || t.handle == "!!" {
                format!("!!{}", t.suffix)
            } else if t.handle == "!" && t.suffix.is_empty() {
                "!".to_string()
            } else if t.handle == "!" {
                format!("!{}", t.suffix)
            } else {
                format!("{}{}", t.handle, t.suffix)
            }
        }
    }
}

fn short_tag(tag: &str) -> String {
    if let Some(rest) = tag.strip_prefix(LONG_TAG_PREFIX) {
        format!("!!{rest}")
    } else {
        tag.to_string()
    }
}

fn resolvable_tag(tag: &str) -> bool {
    matches!(
        tag,
        "" | STR_TAG | BOOL_TAG | INT_TAG | FLOAT_TAG | NULL_TAG | TIMESTAMP_TAG
    )
}

enum StackFrame {
    Doc,
    Seq {
        items: Vec<(usize, RawNode)>,
        anchor: usize,
        tag: String,
        line: usize,
    },
    Map {
        pairs: Vec<(RawNode, usize, RawNode)>,
        pending_key: Option<(RawNode, usize)>,
        anchor: usize,
        tag: String,
        line: usize,
    },
}

#[derive(Default)]
struct AstLoader {
    docs: Vec<Option<RawNode>>,
    anchors: HashMap<usize, RawNode>,
    stack: Vec<StackFrame>,
}

impl AstLoader {
    fn push_node(&mut self, node: RawNode, anchor: usize, line: usize) {
        if anchor != 0 {
            self.anchors.insert(anchor, node.clone());
        }
        match self.stack.last_mut() {
            Some(StackFrame::Doc) => {
                if let Some(last) = self.docs.last_mut() {
                    *last = Some(node);
                }
            }
            Some(StackFrame::Seq { items, .. }) => items.push((line, node)),
            Some(StackFrame::Map {
                pairs, pending_key, ..
            }) => {
                if let Some((k, kline)) = pending_key.take() {
                    pairs.push((k, kline, node));
                } else {
                    *pending_key = Some((node, line));
                }
            }
            None => {}
        }
    }
}

impl<'input> SpannedEventReceiver<'input> for AstLoader {
    fn on_event(&mut self, ev: Event<'input>, span: Span) {
        let line = span.start.line();
        match ev {
            Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
            Event::DocumentStart(_) => {
                self.docs.push(None);
                self.stack.push(StackFrame::Doc);
            }
            Event::DocumentEnd => {
                self.stack.pop();
            }
            Event::Alias(id) => {
                self.push_node(RawNode::Alias(id), 0, line);
            }
            Event::Scalar(val, style, anchor, tag) => {
                let node = RawNode::Scalar {
                    value: val.into_owned(),
                    style,
                    tag: tag_to_string(tag),
                };
                self.push_node(node, anchor, line);
            }
            Event::SequenceStart(anchor, tag) => {
                self.stack.push(StackFrame::Seq {
                    items: Vec::new(),
                    anchor,
                    tag: tag_to_string(tag),
                    line,
                });
            }
            Event::SequenceEnd => {
                if let Some(StackFrame::Seq {
                    items,
                    anchor,
                    tag,
                    line,
                }) = self.stack.pop()
                {
                    self.push_node(RawNode::Sequence { items, tag }, anchor, line);
                }
            }
            Event::MappingStart(anchor, tag) => self.stack.push(StackFrame::Map {
                pairs: Vec::new(),
                pending_key: None,
                anchor,
                tag: tag_to_string(tag),
                line,
            }),
            Event::MappingEnd => {
                if let Some(StackFrame::Map {
                    pairs,
                    anchor,
                    tag,
                    line,
                    ..
                }) = self.stack.pop()
                {
                    self.push_node(RawNode::Mapping { pairs, tag }, anchor, line);
                }
            }
        }
    }
}

/// Parses YAML documents using saphyr-parser and decodes each document with exact yaml.v3 rules.
pub fn parse_yaml_documents(text: &str) -> Result<Vec<YamlVal>, Error> {
    parse_with_lines(text, &mut HashMap::new())
}

pub(crate) fn parse_with_lines(
    text: &str,
    lines: &mut HashMap<String, usize>,
) -> Result<Vec<YamlVal>, Error> {
    let src = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut loader = AstLoader::default();
    Parser::new_from_str(src)
        .load(&mut loader, true)
        .map_err(|e| Error::new(format!("parse policy YAML: {e}")))?;
    let mut dec = Decoder {
        anchors: &loader.anchors,
        path: String::new(),
        lines,
        active_aliases: HashSet::new(),
        decode_count: 0,
        alias_count: 0,
        alias_depth: 0,
    };
    loader
        .docs
        .iter()
        .map(|doc| doc.as_ref().map_or(Ok(YamlVal::Null), |n| dec.decode(n)))
        .collect()
}

const ALIAS_RATIO_LOW: usize = 400_000;
const ALIAS_RATIO_HIGH: usize = 4_000_000;

fn allowed_alias_ratio(decode_count: usize) -> f64 {
    if decode_count <= ALIAS_RATIO_LOW {
        0.99
    } else if decode_count >= ALIAS_RATIO_HIGH {
        0.10
    } else {
        0.99 - 0.89
            * ((decode_count - ALIAS_RATIO_LOW) as f64
                / (ALIAS_RATIO_HIGH - ALIAS_RATIO_LOW) as f64)
    }
}

struct Decoder<'a> {
    path: String,
    lines: &'a mut HashMap<String, usize>,
    anchors: &'a HashMap<usize, RawNode>,
    active_aliases: HashSet<usize>,
    decode_count: usize,
    alias_count: usize,
    alias_depth: usize,
}

impl<'a> Decoder<'a> {
    fn check_budget(&mut self) -> Result<(), Error> {
        self.decode_count += 1;
        if self.alias_depth > 0 {
            self.alias_count += 1;
        }
        if self.alias_count > 100
            && self.decode_count > 1000
            && (self.alias_count as f64) / (self.decode_count as f64)
                > allowed_alias_ratio(self.decode_count)
        {
            return Err(Error::new("document contains excessive aliasing"));
        }
        Ok(())
    }

    fn with_alias<T>(
        &mut self,
        id: usize,
        f: impl FnOnce(&mut Self, &'a RawNode) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !self.active_aliases.insert(id) {
            return Err(Error::new("anchor value contains itself"));
        }
        let target = self
            .anchors
            .get(&id)
            .ok_or_else(|| Error::new(format!("unknown alias {id}")))?;
        self.alias_depth += 1;
        let res = f(self, target);
        self.alias_depth -= 1;
        self.active_aliases.remove(&id);
        res
    }

    fn decode(&mut self, node: &'a RawNode) -> Result<YamlVal, Error> {
        self.check_budget()?;
        match node {
            RawNode::Alias(id) => self.with_alias(*id, |this, target| this.decode(target)),
            RawNode::Scalar { value, style, tag } => decode_scalar(value, *style, tag),
            RawNode::Sequence { items, tag } => {
                let st = short_tag(tag);
                if st == NULL_TAG {
                    return Ok(YamlVal::Null);
                }
                if !st.is_empty() && st != "!" && st != SEQ_TAG && st.starts_with("!!") {
                    return Err(Error::new(format!("cannot decode !!seq as a {st}")));
                }
                items
                    .iter()
                    .enumerate()
                    .map(|(i, (line, item))| {
                        let n = self.path.len();
                        self.path.push_str(&format!("[{i}]"));
                        self.lines.insert(self.path.clone(), *line);
                        let result = self.decode(item);
                        self.path.truncate(n);
                        result
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map(YamlVal::Seq)
            }
            RawNode::Mapping { pairs, tag } => {
                let st = short_tag(tag);
                if st == NULL_TAG {
                    return Ok(YamlVal::Null);
                }
                if !st.is_empty() && st != "!" && st != MAP_TAG && st.starts_with("!!") {
                    return Err(Error::new(format!("cannot decode !!map as a {st}")));
                }
                let mut entries: Vec<(KeyVal, String, YamlVal)> = Vec::with_capacity(pairs.len());
                self.decode_mapping_into(pairs, &mut entries, None)?;
                Ok(YamlVal::Map(
                    entries.into_iter().map(|(_, ks, v)| (ks, v)).collect(),
                ))
            }
        }
    }

    fn decode_mapping_into(
        &mut self,
        pairs: &'a [(RawNode, usize, RawNode)],
        out: &mut Vec<(KeyVal, String, YamlVal)>,
        mut merged_fields: Option<&mut HashSet<KeyVal>>,
    ) -> Result<(), Error> {
        let mut seen_local: HashMap<KeyVal, usize> = HashMap::with_capacity(pairs.len());
        let mut merge_node: Option<&RawNode> = None;

        for (k_node, k_line, v_node) in pairs {
            if is_merge_key(k_node) {
                if let Some(&first) = seen_local.get(&KeyVal::String("<<".to_string())) {
                    return Err(Error::new(format!(
                        "line {k_line}: mapping key \"<<\" already defined at line {first}"
                    )));
                }
                seen_local.insert(KeyVal::String("<<".to_string()), *k_line);
                merge_node = Some(v_node);
                continue;
            }
            let k_val = self.decode(k_node)?;
            let k_key = k_val.as_key()?;
            if let Some(&first) = seen_local.get(&k_key) {
                return Err(Error::new(format!(
                    "line {k_line}: mapping key {:?} already defined at line {first}",
                    k_val.go_sprint()
                )));
            }
            seen_local.insert(k_key.clone(), *k_line);
            if let Some(ref mut mf) = merged_fields {
                if mf.contains(&k_key) {
                    continue;
                }
                mf.insert(k_key.clone());
            }
            let key = k_val.go_sprint();
            let n = self.path.len();
            if n != 0 {
                self.path.push('.')
            }
            self.path.push_str(&key);
            self.lines.insert(self.path.clone(), *k_line);
            let v_val = self.decode(v_node)?;
            self.path.truncate(n);
            out.push((k_key, key, v_val));
        }

        if let Some(m_node) = merge_node {
            if let Some(mf) = merged_fields {
                self.apply_merge(m_node, out, mf)?;
            } else {
                let mut local_mf: HashSet<KeyVal> = seen_local.into_keys().collect();
                self.apply_merge(m_node, out, &mut local_mf)?;
            }
        }
        Ok(())
    }

    fn merge_one(
        &mut self,
        node: &'a RawNode,
        out: &mut Vec<(KeyVal, String, YamlVal)>,
        merged_fields: &mut HashSet<KeyVal>,
    ) -> Result<(), Error> {
        let mut run = |this: &mut Self, target: &'a RawNode| match target {
            RawNode::Mapping { pairs, .. } => {
                this.decode_mapping_into(pairs, out, Some(merged_fields))
            }
            _ => Err(Error::new(
                "map merge requires map or sequence of maps as the value",
            )),
        };
        match node {
            RawNode::Alias(id) => self.with_alias(*id, run),
            other => run(self, other),
        }
    }

    fn apply_merge(
        &mut self,
        merge_node: &'a RawNode,
        out: &mut Vec<(KeyVal, String, YamlVal)>,
        merged_fields: &mut HashSet<KeyVal>,
    ) -> Result<(), Error> {
        let target = match merge_node {
            RawNode::Alias(id) => self
                .anchors
                .get(id)
                .ok_or_else(|| Error::new(format!("unknown alias {id}")))?,
            other => other,
        };
        match target {
            RawNode::Mapping { .. } => self.merge_one(merge_node, out, merged_fields),
            RawNode::Sequence { items, .. } => {
                for (_, item) in items {
                    self.merge_one(item, out, merged_fields)?;
                }
                Ok(())
            }
            _ => Err(Error::new(
                "map merge requires map or sequence of maps as the value",
            )),
        }
    }
}

fn is_merge_key(n: &RawNode) -> bool {
    match n {
        RawNode::Scalar { value, style, tag } => {
            // In yaml.v3, a quoted "<<" has indicatedString()=true unless explicitly !!merge.
            let st = short_tag(tag);
            if st == MERGE_TAG {
                return value == "<<";
            }
            *style == ScalarStyle::Plain && value == "<<" && (tag.is_empty() || tag == "!")
        }
        _ => false,
    }
}

/// Exact port of yaml.v3 Node.indicatedString() + decoder.scalar() + resolve().
fn decode_scalar(value: &str, style: ScalarStyle, raw_tag: &str) -> Result<YamlVal, Error> {
    let st = short_tag(raw_tag);
    let indicated_string =
        st == STR_TAG || ((raw_tag.is_empty() || raw_tag == "!") && style != ScalarStyle::Plain);
    if indicated_string {
        return Ok(YamlVal::String(value.to_string()));
    }
    let (rtag, resolved) = resolve_yaml_v3(&st, value)?;
    if rtag == BINARY_TAG {
        if let YamlVal::String(ref b64) = resolved {
            let cleaned: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .map_err(|_| Error::new("!!binary value contains invalid base64 data"))?;
            let s = String::from_utf8(decoded)
                .map_err(|_| Error::only_new("!!binary value is not valid UTF-8"))?;
            return Ok(YamlVal::String(s));
        }
    }
    Ok(resolved)
}

/// Resolve a scalar according to its explicit or inferred tag.
fn resolve_yaml_v3(tag: &str, input: &str) -> Result<(&'static str, YamlVal), Error> {
    let tag = if tag == "!" { "" } else { tag };
    if !resolvable_tag(tag) {
        // Non-resolvable tags (including !!binary and custom !tags) keep their raw string.
        if tag == BINARY_TAG {
            return Ok((BINARY_TAG, YamlVal::String(input.to_string())));
        }
        return Ok((STR_TAG, YamlVal::String(input.to_string())));
    }

    let (mut rtag, mut out) = resolve_inner(tag, input);

    // Check explicit tags after resolving the scalar.
    if tag.is_empty() || tag == rtag || tag == STR_TAG || tag == BINARY_TAG {
        return Ok((rtag, out));
    }
    if tag == FLOAT_TAG && rtag == INT_TAG {
        if let YamlVal::Int(i) = out {
            rtag = FLOAT_TAG;
            out = YamlVal::Float(i as f64);
            return Ok((rtag, out));
        }
    }
    Err(Error::new(format!(
        "cannot decode {rtag} `{input}` as a {tag}"
    )))
}

fn resolve_inner(tag: &str, input: &str) -> (&'static str, YamlVal) {
    let hint = if input.is_empty() {
        b'N'
    } else {
        match input.as_bytes()[0] {
            b'+' | b'-' => b'S',
            b'0'..=b'9' => b'D',
            b'y' | b'Y' | b'n' | b'N' | b't' | b'T' | b'f' | b'F' | b'o' | b'O' | b'~' => b'M',
            b'.' => b'.',
            _ => 0,
        }
    };

    if hint != 0 && tag != STR_TAG && tag != BINARY_TAG {
        // resolveMap lookup
        match input {
            "true" | "True" | "TRUE" => return (BOOL_TAG, YamlVal::Bool(true)),
            "false" | "False" | "FALSE" => return (BOOL_TAG, YamlVal::Bool(false)),
            "" | "~" | "null" | "Null" | "NULL" => return (NULL_TAG, YamlVal::Null),
            ".nan" | ".NaN" | ".NAN" => return (FLOAT_TAG, YamlVal::Float(f64::NAN)),
            ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
                return (FLOAT_TAG, YamlVal::Float(f64::INFINITY))
            }
            "-.inf" | "-.Inf" | "-.INF" => return (FLOAT_TAG, YamlVal::Float(f64::NEG_INFINITY)),
            "<<" => return (MERGE_TAG, YamlVal::String("<<".to_string())),
            _ => {}
        }

        match hint {
            b'M' => {}
            b'.' => {
                if let Some(f) = go_parse_float_strict(input) {
                    return (FLOAT_TAG, YamlVal::Float(f));
                }
            }
            b'D' | b'S' => {
                if tag.is_empty() || tag == TIMESTAMP_TAG {
                    if let Some((json, go_string, json_err)) = parse_yaml_timestamp(input) {
                        return (
                            TIMESTAMP_TAG,
                            YamlVal::Timestamp {
                                json,
                                go_string,
                                json_err,
                            },
                        );
                    }
                }

                let plain = input.replace('_', "");
                if let Some(iv) = go_parse_int64(&plain) {
                    return (INT_TAG, YamlVal::Int(iv));
                }
                if let Some(uv) = go_parse_uint64(&plain) {
                    return (INT_TAG, YamlVal::Uint(uv));
                }
                if is_yaml_style_float(&plain) {
                    if let Some(fv) = go_parse_float_strict(&plain) {
                        return (FLOAT_TAG, YamlVal::Float(fv));
                    }
                }
            }
            _ => {}
        }
    }

    (STR_TAG, YamlVal::String(input.to_string()))
}

fn split_int_radix(s: &str) -> Option<(u32, &str)> {
    if s.is_empty() || s.starts_with('+') || s.starts_with('-') {
        return None;
    }
    let (radix, digits) = if let Some(r) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (8, r)
    } else if let Some(r) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (2, r)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    if digits.is_empty() || digits.starts_with('+') || digits.starts_with('-') {
        return None;
    }
    Some((radix, digits))
}

/// Port of Go strconv.ParseInt(s, 0, 64) on a string with `_` already removed.
fn go_parse_int64(s: &str) -> Option<i64> {
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let (radix, digits) = split_int_radix(rest)?;
    let u = u64::from_str_radix(digits, radix).ok()?;
    if neg {
        if u <= i64::MAX as u64 {
            Some(-(u as i64))
        } else if u == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            None
        }
    } else {
        i64::try_from(u).ok()
    }
}

/// Port of Go strconv.ParseUint(s, 0, 64) on a string with `_` already removed.
fn go_parse_uint64(s: &str) -> Option<u64> {
    let (radix, digits) = split_int_radix(s)?;
    u64::from_str_radix(digits, radix).ok()
}

/// Exact match for yaml.v3 `yamlStyleFloat`:
/// `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`
fn is_yaml_style_float(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    if i >= b.len() {
        return false;
    }
    if b[i] == b'.' {
        i += 1;
        let d0 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == d0 {
            return false;
        }
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
        }
    } else {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let e0 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == e0 {
            return false;
        }
    }
    i == b.len()
}

/// Parses a finite float like Go strconv.ParseFloat (overflow returns None so 1e400 stays text).
fn go_parse_float_strict(s: &str) -> Option<f64> {
    if s.is_empty()
        || s.bytes()
            .any(|b| !(b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E')))
    {
        return None;
    }
    let v: f64 = s.parse().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v)
}

/// Port of yaml.v3 parseTimestamp (`allowedTimestampFormats`).
/// Returns `(rfc3339_nano_json, go_time_string, json_marshal_err)` matching Go time.Parse + MarshalJSON.
pub(crate) fn parse_yaml_timestamp(s: &str) -> Option<(String, String, bool)> {
    let b = s.as_bytes();
    if b.len() < 8 || !b[0..4].iter().all(|c| c.is_ascii_digit()) || b[4] != b'-' {
        return None;
    }
    let year: u32 = s[0..4].parse().ok()?;
    let mut i = 5;
    let (month, ni) = read_1_or_2_digits(b, i)?;
    if !(1..=12).contains(&month) || b.get(ni) != Some(&b'-') {
        return None;
    }
    i = ni + 1;
    let (day, ni) = read_1_or_2_digits(b, i)?;
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    i = ni;

    if i == b.len() {
        let json = format!("{year:04}-{month:02}-{day:02}T00:00:00Z");
        let go_s = format!("{year:04}-{month:02}-{day:02} 00:00:00 +0000 UTC");
        return Some((json, go_s, false));
    }

    let sep = b[i];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    i += 1;

    // Hour: Go time.Parse accepts 1 or 2 digits for "15" in this layout.
    let (hour, ni) = read_1_or_2_digits(b, i)?;
    if hour > 23 || b.get(ni) != Some(&b':') {
        return None;
    }
    i = ni + 1;

    let (min, ni) = read_1_or_2_digits(b, i)?;
    if min > 59 || b.get(ni) != Some(&b':') {
        return None;
    }
    i = ni + 1;

    let (sec, ni) = read_1_or_2_digits(b, i)?;
    if sec > 59 {
        return None;
    }
    i = ni;

    // Optional fractional seconds (.999999999 -> 1+ digits, truncated to 9 nanosecond digits)
    let mut frac = String::new();
    if matches!(b.get(i), Some(b'.' | b',')) {
        i += 1;
        let f0 = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let flen = i - f0;
        if flen == 0 {
            return None;
        }
        let trunc_end = f0 + flen.min(9);
        let trimmed = s[f0..trunc_end].trim_end_matches('0');
        if !trimmed.is_empty() {
            frac.push('.');
            frac.push_str(trimmed);
        }
    }

    let (tz_json, tz_go, json_err) = if (sep == b' ' && i == b.len())
        || (sep != b' ' && i + 1 == b.len() && b[i] == b'Z')
    {
        ("Z".to_string(), "+0000 UTC".to_string(), false)
    } else if sep != b' ' && i + 6 == b.len() && (b[i] == b'+' || b[i] == b'-') && b[i + 3] == b':'
    {
        let sign = b[i] as char;
        if !(b[i + 1].is_ascii_digit()
            && b[i + 2].is_ascii_digit()
            && b[i + 4].is_ascii_digit()
            && b[i + 5].is_ascii_digit())
        {
            return None;
        }
        let tzh: u32 = s[i + 1..i + 3].parse().ok()?;
        let tzm: u32 = s[i + 4..i + 6].parse().ok()?;
        if tzh > 24 || tzm > 60 {
            return None;
        }
        // Go accepts minute 60 and normalizes the total offset.
        let (tzh, tzm) = (tzh + tzm / 60, tzm % 60);
        if tzh == 0 && tzm == 0 {
            ("Z".to_string(), "+0000 UTC".to_string(), false)
        } else {
            let z = format!("{sign}{tzh:02}{tzm:02}");
            (
                format!("{sign}{tzh:02}:{tzm:02}"),
                format!("{z} {z}"),
                tzh >= 24,
            )
        }
    } else {
        return None;
    };
    Some((
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}{frac}{tz_json}"),
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}{frac} {tz_go}"),
        json_err,
    ))
}

fn read_1_or_2_digits(b: &[u8], i: usize) -> Option<(u32, usize)> {
    if i >= b.len() || !b[i].is_ascii_digit() {
        return None;
    }
    let d1 = u32::from(b[i] - b'0');
    if i + 1 < b.len() && b[i + 1].is_ascii_digit() {
        let d2 = u32::from(b[i + 1] - b'0');
        Some((d1 * 10 + d2, i + 2))
    } else {
        Some((d1, i + 1))
    }
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
