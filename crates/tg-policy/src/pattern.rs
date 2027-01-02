//! Go RE2 pattern translation, minimized DFA table export (TG_S_TABLES),
//! and Thompson NFA program export (TG_S_PROGS / TG_S_INSTS).

use crate::format::*;
use crate::Error;
use regex_automata::dfa::{dense, Automaton};
use regex_automata::nfa::thompson::{self, WhichCaptures};
use regex_automata::util::primitives::StateID;
use regex_automata::{util::syntax, Anchored, Input, MatchKind};
use regex_syntax::ast::{parse::ParserBuilder as AstParser, Ast, RepetitionKind, RepetitionRange};
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, Hir, HirKind, Look};
use regex_syntax::ParserBuilder;
use std::collections::{HashMap, VecDeque};

pub const MAX_DFA_STATES: usize = 20_000;
pub const MAX_DFA_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CompiledTable {
    pub states: u32,
    pub classes: u32,
    pub stride: u32,
    pub start: u32,
    pub byte_class: [u8; 256],
    pub trans: Vec<u16>,
    pub last: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TgInst {
    pub op: u32,
    pub a: u32,
    pub b: u32,
    pub next: u32,
}

const fn inst(op: u32, a: u32, b: u32, next: u32) -> TgInst {
    TgInst { op, a, b, next }
}

#[derive(Debug, Clone)]
pub struct CompiledProg {
    pub insts: Vec<TgInst>,
    pub sets: Vec<Vec<u32>>,
    pub start: u32,
    pub anchored: u32,
}

#[derive(Debug, Clone)]
pub enum CompiledPattern {
    Table(Box<CompiledTable>),
    Prog(CompiledProg),
}

const GO_CATEGORIES: &[&str] = &[
    "C", "Cc", "Cf", "Cn", "Co", "Cs", "L", "LC", "Ll", "Lm", "Lo", "Lt", "Lu", "M", "Mc", "Me",
    "Mn", "N", "Nd", "Nl", "No", "P", "Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps", "S", "Sc", "Sk",
    "Sm", "So", "Z", "Zl", "Zp", "Zs",
];

const GO_SCRIPTS: &str = "\
Adlam Ahom Arabic Armenian Avestan Balinese Bamum Batak Bengali Bhaiksuki Bopomofo Brahmi Braille \
Buginese Buhid Carian Chakma Cham Cherokee Chorasmian Common Coptic Cuneiform Cypriot Cyrillic \
Deseret Devanagari Dogra Duployan Elbasan Elymaic Ethiopic Georgian Glagolitic Gothic Grantha \
Greek Gujarati Gurmukhi Han Hangul Hanunoo Hatran Hebrew Hiragana Inherited Javanese Kaithi \
Kannada Katakana Kawi Kharoshthi Khmer Khojki Khudawadi Lao Latin Lepcha Limbu Lisu Lycian Lydian \
Mahajani Makasar Malayalam Mandaic Manichaean Marchen Medefaidrin Miao Modi Mongolian Mro Multani \
Myanmar Nabataean Nandinagari Newa Nko Nushu Ogham Oriya Osage Osmanya Palmyrene Phoenician \
Rejang Runic Samaritan Saurashtra Sharada Shavian Siddham Sinhala Sogdian Soyombo Sundanese \
Syriac Tagalog Tagbanwa Takri Tamil Tangsa Tangut Telugu Thaana Thai Tibetan Tifinagh Tirhuta \
Toto Ugaritic Vai Vithkuqi Wancho Yezidi Yi";

const GO_CATEGORY_ALIASES: &str = "\
Casedletter=LC Closepunctuation=Pe Cntrl=Cc Combiningmark=M Connectorpunctuation=Pc Control=Cc \
Currencysymbol=Sc Dashpunctuation=Pd Decimalnumber=Nd Digit=Nd Enclosingmark=Me \
Finalpunctuation=Pf Format=Cf Initialpunctuation=Pi Letter=L Letternumber=Nl Lineseparator=Zl \
Lowercaseletter=Ll Mark=M Mathsymbol=Sm Modifierletter=Lm Modifiersymbol=Sk Nonspacingmark=Mn \
Number=N Openpunctuation=Ps Other=C Otherletter=Lo Othernumber=No Otherpunctuation=Po \
Othersymbol=So Paragraphseparator=Zp Privateuse=Co Punct=P Punctuation=P Separator=Z \
Spaceseparator=Zs Spacingmark=Mc Surrogate=Cs Symbol=S Titlecaseletter=Lt Unassigned=Cn \
Uppercaseletter=Lu";

const GO_POSIX_CLASSES: &[&str] = &[
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit",
];

fn canonical_prop_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut first = true;
    for ch in name.chars().filter(|c| !matches!(c, '_' | '-' | ' ')) {
        out.push(if first {
            first = false;
            ch.to_ascii_uppercase()
        } else {
            ch.to_ascii_lowercase()
        });
    }
    out
}

fn resolve_go_unicode_prop(raw: &str) -> Option<(&'static str, bool)> {
    let canon = canonical_prop_name(raw);
    match canon.as_str() {
        "Any" => return Some(("Any", false)),
        "Assigned" => return Some(("Cn", true)),
        "Ascii" => return Some(("ASCII", false)),
        "Lc" => return Some(("LC", false)),
        _ => {}
    }
    if let Ok(idx) = GO_CATEGORIES.binary_search(&canon.as_str()) {
        return Some((GO_CATEGORIES[idx], false));
    }
    if let Some(s) = GO_SCRIPTS.split(' ').find(|&s| s == canon) {
        return Some((s, false));
    }
    GO_CATEGORY_ALIASES
        .split(' ')
        .filter_map(|p| p.split_once('='))
        .find(|&(k, _)| k == canon)
        .map(|(_, v)| (v, false))
}

fn push_flag_bits(out: &mut String, mask: u8) {
    for (bit, ch) in [(1, 'i'), (2, 'm'), (4, 's'), (8, 'U')] {
        if mask & bit != 0 {
            out.push(ch);
        }
    }
}

fn parse_go_octal(first: char, cs: &[char], i: &mut usize) -> Result<String, Error> {
    if first != '0' && !cs.get(*i).is_some_and(|c| matches!(c, '0'..='7')) {
        return Err(Error::new(format!("invalid escape sequence: \\{first}")));
    }
    let mut val = (first as u32) - ('0' as u32);
    for _ in 0..2 {
        if let Some(&d) = cs.get(*i).filter(|&&c| matches!(c, '0'..='7')) {
            val = val * 8 + ((d as u32) - ('0' as u32));
            *i += 1;
        } else {
            break;
        }
    }
    Ok(format!("\\x{{{val:x}}}"))
}

fn skip_named_group(cs: &[char], start: usize) -> Result<usize, Error> {
    let mut j = start;
    while j < cs.len() && cs[j] != '>' {
        if !(cs[j].is_ascii_alphanumeric() || cs[j] == '_') {
            return Err(Error::new("invalid named capture group"));
        }
        j += 1;
    }
    if j == start || cs.get(j) != Some(&'>') {
        return Err(Error::new("invalid named capture group"));
    }
    Ok(j + 1)
}

fn push_regex_escaped_char(out: &mut String, c: char) {
    match c {
        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
            out.push('\\');
            out.push(c);
        }
        _ => out.push(c),
    }
}

/// Escapes a literal string for regex matching (for contains / starts_with / ends_with).
pub fn regex_escape(lit: &str) -> String {
    let mut out = String::with_capacity(lit.len() * 2);
    for c in lit.chars() {
        push_regex_escaped_char(&mut out, c);
    }
    out
}

// These code points had no simple fold in Unicode 15.0. Keep their
// original membership when a newer parser folds a class or literal.
fn fold_15(out: &mut String, start: usize) {
    let atom = &out[start..];
    if atom.is_ascii() && !atom.contains(r"\x{") && !atom.contains(r"\p{") && !atom.contains(r"\P{")
    {
        return;
    }
    fn class(atom: &str, fold: bool) -> Option<ClassUnicode> {
        match ParserBuilder::new()
            .case_insensitive(fold)
            .build()
            .parse(atom)
            .ok()?
            .into_kind()
        {
            HirKind::Class(Class::Unicode(c)) => Some(c),
            HirKind::Literal(l) => {
                let ch = std::str::from_utf8(&l.0).ok()?.chars().next()?;
                Some(ClassUnicode::new([ClassUnicodeRange::new(ch, ch)]))
            }
            _ => None,
        }
    }
    let Some(mut folded) = class(atom, true) else {
        return;
    };
    let Some(mut original) = class(atom, false) else {
        return;
    };
    static EXCEPTIONS: std::sync::LazyLock<ClassUnicode> = std::sync::LazyLock::new(|| {
        class(
            concat!(
                r"[\x{19b}\x{264}\x{390}\x{3b0}\x{1c89}-\x{1c8a}\x{1fd3}\x{1fe3}",
                r"\x{a7cb}-\x{a7cd}\x{a7da}-\x{a7dc}\x{fb05}\x{fb06}",
                r"\x{10d50}-\x{10d65}\x{10d70}-\x{10d85}]"
            ),
            false,
        )
        .expect("fixed Unicode fold exceptions")
    });
    original.intersect(&EXCEPTIONS);
    let mut added = folded.clone();
    added.intersect(&EXCEPTIONS);
    if original != added {
        folded.difference(&EXCEPTIONS);
        folded.union(&original);
        out.truncate(start);
        out.push_str(&format!("(?-i:{})", Hir::class(Class::Unicode(folded))));
    }
}

/// Translates Go RE2 syntax to Rust regex-syntax semantics and rejects patterns
/// that Go's regexp.Compile refuses.
pub fn translate_re2(pat: &str) -> Result<String, Error> {
    let cs: Vec<char> = pat.chars().collect();
    let mut out = String::with_capacity(pat.len() * 2);
    let mut i = 0usize;
    let mut in_cls = false;
    let mut cls_start = false;
    let mut class_offset = 0;
    let mut have_atom = false;
    let mut in_range = false;
    let mut last_repeat = false;
    let mut sep_after_repeat = false;
    let mut pending_flags = String::new();
    // Track (?i) flag stack per group so negated classes inside (?i) match Go RE2 folding.
    let mut case_stack: Vec<bool> = vec![false];

    while i < cs.len() {
        let c = cs[i];
        if !in_cls {
            if matches!(c, '*' | '+' | '?') {
                if last_repeat {
                    return Err(Error::new(format!("invalid nested repeat operator: {c}")));
                }
                if c == '?' && sep_after_repeat {
                    out.push_str("{0,1}");
                } else {
                    out.push(c);
                }
                i += 1;
                if cs.get(i) == Some(&'?') {
                    out.push('?');
                    i += 1;
                }
                last_repeat = true;
                sep_after_repeat = false;
                continue;
            }
            if c == '{' {
                if let Some((end_idx, min_r, max_r)) = parse_go_repeat(&cs, i) {
                    if min_r > 1000 || max_r.is_some_and(|m| m > 1000 || m < min_r) {
                        return Err(Error::new(format!(
                            "invalid repeat count: {}",
                            short(&cs[i..=end_idx].iter().collect::<String>())
                        )));
                    }
                    if last_repeat {
                        return Err(Error::new("invalid nested repeat operator"));
                    }
                    out.extend(&cs[i..=end_idx]);
                    i = end_idx + 1;
                    if cs.get(i) == Some(&'?') {
                        out.push('?');
                        i += 1;
                    }
                    last_repeat = true;
                    sep_after_repeat = false;
                    continue;
                }
            }
            if c == '\\'
                && cs.get(i + 1) == Some(&'Q')
                && (i + 2 >= cs.len() || (cs[i + 2] == '\\' && cs.get(i + 3) == Some(&'E')))
            {
                // Empty \Q\E (or trailing \Q) emits nothing; keep pending_flags deferred.
                i = if i + 2 >= cs.len() { i + 2 } else { i + 4 };
                if last_repeat {
                    sep_after_repeat = true;
                }
                last_repeat = false;
                continue;
            }
            if c == '(' && cs.get(i + 1) == Some(&'?') {
                // Handle inline flag-only groups (?flags) before flushing pending_flags
                // so a repeat immediately after (?flags) still attaches to the preceding atom.
                let is_noncap = cs.get(i + 2) == Some(&':');
                let is_named = (cs.get(i + 2) == Some(&'P') && cs.get(i + 3) == Some(&'<'))
                    || cs.get(i + 2) == Some(&'<');
                if !is_noncap && !is_named {
                    let mut j = i + 2;
                    let mut neg = false;
                    let mut saw_flag = false;
                    let mut pos_mask = 0u8;
                    let mut neg_mask = 0u8;
                    let mut new_case = *case_stack.last().unwrap_or(&false);
                    while j < cs.len() && cs[j] != ')' && cs[j] != ':' {
                        let bit = match cs[j] {
                            '-' if !neg => {
                                neg = true;
                                saw_flag = false;
                                j += 1;
                                continue;
                            }
                            'i' => {
                                new_case = !neg;
                                1u8
                            }
                            'm' => 2u8,
                            's' => 4u8,
                            'U' => 8u8,
                            bad => {
                                return Err(Error::new(format!(
                                    "invalid or unsupported RE2 flag: (?{bad}"
                                )));
                            }
                        };
                        saw_flag = true;
                        if neg {
                            neg_mask |= bit;
                            pos_mask &= !bit;
                        } else {
                            pos_mask |= bit;
                        }
                        j += 1;
                    }
                    if neg && !saw_flag {
                        return Err(Error::new("invalid empty negated flags (?-)"));
                    }
                    let delim = *cs
                        .get(j)
                        .ok_or_else(|| Error::new("unterminated group flags"))?;
                    if delim == ':' {
                        out.push_str(&pending_flags);
                        pending_flags.clear();
                    }
                    let target = if delim == ':' {
                        &mut out
                    } else {
                        &mut pending_flags
                    };
                    if delim == ':' || pos_mask != 0 || neg_mask != 0 {
                        target.push_str("(?");
                        push_flag_bits(target, pos_mask);
                        if neg_mask != 0 {
                            target.push('-');
                            push_flag_bits(target, neg_mask);
                        }
                        target.push(delim);
                    }
                    if delim == ')' {
                        if let Some(top) = case_stack.last_mut() {
                            *top = new_case;
                        }
                        if last_repeat {
                            sep_after_repeat = true;
                        }
                    } else {
                        case_stack.push(new_case);
                        sep_after_repeat = false;
                    }
                    i = j + 1;
                    last_repeat = false;
                    continue;
                }
            }
            if !pending_flags.is_empty() {
                out.push_str(&pending_flags);
                pending_flags.clear();
            }
            sep_after_repeat = false;
            let offset = out.len();
            let ci = *case_stack.last().unwrap_or(&false);
            if c == '\\' {
                let n = *cs
                    .get(i + 1)
                    .ok_or_else(|| Error::new("trailing backslash"))?;
                i += 2;
                match n {
                    'Q' => {
                        while i < cs.len() {
                            if cs[i] == '\\' && cs.get(i + 1) == Some(&'E') {
                                i += 2;
                                break;
                            }
                            let start = out.len();
                            push_regex_escaped_char(&mut out, cs[i]);
                            if ci && !cs[i].is_ascii() {
                                fold_15(&mut out, start);
                            }
                            i += 1;
                        }
                    }
                    'E' => return Err(Error::new("invalid escape sequence: \\E")),
                    '0'..='7' => out.push_str(&parse_go_octal(n, &cs, &mut i)?),
                    's' => out.push_str("[\\t\\n\\f\\r ]"),
                    'S' => out.push_str("[^\\t\\n\\f\\r ]"),
                    'd' => out.push_str("[0-9]"),
                    'D' => out.push_str("[^0-9]"),
                    // Go RE2 expands \w to [0-9A-Za-z_] and applies (?i) Unicode folding
                    // (matching U+017F and U+212A under (?i)).
                    'w' => out.push_str("[0-9A-Za-z_]"),
                    'W' => {
                        if *case_stack.last().unwrap_or(&false) {
                            // Under (?i), Go negates AFTER folding, excluding U+017F and U+212A.
                            out.push_str("(?-i:[^0-9A-Za-z_\\u{017f}\\u{212a}])");
                        } else {
                            out.push_str("[^0-9A-Za-z_]");
                        }
                    }
                    'b' => out.push_str("(?-u:\\b)"),
                    'B' => out.push_str("(?-u:\\B)"),
                    'A' | 'z' | 'a' | 'f' | 'n' | 'r' | 't' | 'v' => {
                        out.push('\\');
                        out.push(n);
                    }
                    'x' => out.push_str(&hex_atom(&cs, &mut i, false, false)?),
                    'p' | 'P' => out.push_str(&parse_go_unicode_prop(
                        n,
                        &cs,
                        &mut i,
                        false,
                        *case_stack.last().unwrap_or(&false),
                    )?),
                    ch if ch.is_ascii() && !ch.is_ascii_alphanumeric() => {
                        out.push_str(&format!("\\x{:02x}", ch as u8));
                    }
                    other => {
                        return Err(Error::new(format!("invalid escape sequence: \\{other}")));
                    }
                }
                if ci && matches!(n, 'x' | 'p' | 'P' | '0'..='7') {
                    fold_15(&mut out, offset);
                }
            } else if c == '(' {
                if cs.get(i + 1) == Some(&'?') {
                    // Check Perl group syntax allowed by Go RE2.
                    if cs.get(i + 2) == Some(&':') {
                        out.push_str("(?:");
                        case_stack.push(*case_stack.last().unwrap_or(&false));
                        i += 3;
                    } else if cs.get(i + 2) == Some(&'P') && cs.get(i + 3) == Some(&'<') {
                        // Go RE2 allows duplicate capture group names; we only evaluate match/no-match.
                        i = skip_named_group(&cs, i + 4)?;
                        out.push('(');
                        case_stack.push(*case_stack.last().unwrap_or(&false));
                    } else {
                        // Go 1.22+ supports (?<name>...) named captures (not lookbehind (?<= / (?<!).
                        if matches!(cs.get(i + 3), Some(&'=') | Some(&'!')) {
                            return Err(Error::new("lookbehind is not supported in RE2"));
                        }
                        i = skip_named_group(&cs, i + 3)?;
                        out.push('(');
                        case_stack.push(*case_stack.last().unwrap_or(&false));
                    }
                } else {
                    out.push('(');
                    case_stack.push(*case_stack.last().unwrap_or(&false));
                    i += 1;
                }
            } else if c == ')' {
                out.push(')');
                if case_stack.len() > 1 {
                    case_stack.pop();
                }
                i += 1;
            } else if c == '{' {
                // Non-quantifier '{' (including a{,3}, a{01}, {foo}, a{) is literal '{'.
                out.push_str("\\{");
                i += 1;
            } else if c == '[' {
                class_offset = offset;
                out.push('[');
                i += 1;
                if cs.get(i) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                in_cls = true;
                cls_start = true;
                have_atom = false;
                in_range = false;
            } else {
                out.push(c);
                if ci && !c.is_ascii() {
                    fold_15(&mut out, offset);
                }
                i += 1;
            }
            last_repeat = false;
            continue;
        }

        // Inside character class [...]
        if c == ']' && !cls_start {
            out.push(']');
            if *case_stack.last().unwrap_or(&false) {
                fold_15(&mut out, class_offset);
            }
            in_cls = false;
            last_repeat = false;
            i += 1;
        } else if c == ']' {
            out.push_str("\\]");
            cls_start = false;
            have_atom = true;
            i += 1;
        } else if c == '[' {
            if !in_range && cs.get(i + 1) == Some(&':') {
                let mut j = i + 2;
                while j + 1 < cs.len() && !(cs[j] == ':' && cs[j + 1] == ']') {
                    j += 1;
                }
                if j + 1 < cs.len() && cs[j] == ':' && cs[j + 1] == ']' {
                    let neg = cs.get(i + 2) == Some(&'^');
                    let st = i + 2 + usize::from(neg);
                    let name: String = cs[st..j].iter().collect();
                    if !GO_POSIX_CLASSES.contains(&name.as_str()) {
                        return Err(Error::new(format!(
                            "invalid POSIX character class {}",
                            short(&name)
                        )));
                    }
                    let ci = *case_stack.last().unwrap_or(&false);
                    if neg && ci {
                        // Under (?i), Go negates AFTER Unicode case-folding, so U+017F and U+212A
                        // must not fold back into ASCII letters s/S and k/K.
                        match name.as_str() {
                            "word" => out.push_str("\\x00-\\x2F\\x3A-\\x40\\x5B-\\x5E\\x60\\x7B-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                            "alnum" => out.push_str("\\x00-\\x2F\\x3A-\\x40\\x5B-\\x60\\x7B-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                            "alpha" | "lower" | "upper" => out.push_str("\\x00-\\x40\\x5B-\\x60\\x7B-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                            "ascii" => out.push_str("\\x{80}-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                            "graph" => out.push_str("\\x00-\\x20\\x7F-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                            "print" => out.push_str("\\x00-\\x1F\\x7F-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                            _ => out.extend(&cs[i..=j + 1]),
                        }
                    } else {
                        out.extend(&cs[i..=j + 1]);
                    }
                    i = j + 2;
                    cls_start = false;
                    have_atom = false;
                    in_range = false;
                    continue;
                }
            }
            out.push_str("\\[");
            cls_start = false;
            (have_atom, in_range) = (!in_range, false);
            i += 1;
        } else if c == '\\' {
            let n = *cs
                .get(i + 1)
                .ok_or_else(|| Error::new("trailing backslash in character class"))?;
            i += 2;
            cls_start = false;
            match n {
                '0'..='7' => {
                    out.push_str(&parse_go_octal(n, &cs, &mut i)?);
                    (have_atom, in_range) = (!in_range, false);
                }
                's' | 'S' | 'd' | 'D' | 'w' | 'W' => {
                    if in_range {
                        return Err(Error::new(format!(
                            "invalid character class range ending in \\{n}"
                        )));
                    }
                    match n {
                        's' => out.push_str("\\t\\n\\f\\r "),
                        'S' => out.push_str("\\x00-\\x08\\x0B\\x0E-\\x1F\\x21-\\x{10FFFF}"),
                        'd' => out.push_str("0-9"),
                        'D' => out.push_str("\\x00-\\x2F\\x3A-\\x{10FFFF}"),
                        'w' => out.push_str("0-9A-Za-z_"),
                        'W' if *case_stack.last().unwrap_or(&false) => out.push_str("\\x00-\\x2F\\x3A-\\x40\\x5B-\\x5E\\x60\\x7B-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}"),
                        'W' => out.push_str("\\x00-\\x2F\\x3A-\\x40\\x5B-\\x5E\\x60\\x7B-\\x{10FFFF}"),
                        _ => unreachable!(),
                    }
                    (have_atom, in_range) = (false, false);
                }
                'p' | 'P' => {
                    if in_range {
                        return Err(Error::new("invalid character class range ending in \\p"));
                    }
                    out.push_str(&parse_go_unicode_prop(
                        n,
                        &cs,
                        &mut i,
                        true,
                        *case_stack.last().unwrap_or(&false),
                    )?);
                    (have_atom, in_range) = (false, false);
                }
                'x' => {
                    let atom = hex_atom(&cs, &mut i, true, in_range)?;
                    (have_atom, in_range) = (!in_range && atom != r"\P{Any}", false);
                    out.push_str(&atom);
                }
                'a' | 'f' | 'n' | 'r' | 't' | 'v' => {
                    out.push('\\');
                    out.push(n);
                    (have_atom, in_range) = (!in_range, false);
                }
                ch if ch.is_ascii() && !ch.is_ascii_alphanumeric() => {
                    out.push_str(&format!("\\x{:02x}", ch as u8));
                    (have_atom, in_range) = (!in_range, false);
                }
                other => {
                    return Err(Error::new(format!(
                        "invalid escape sequence in character class: \\{other}"
                    )));
                }
            }
        } else if c == '&' || c == '~' {
            out.push('\\');
            out.push(c);
            cls_start = false;
            (have_atom, in_range) = (!in_range, false);
            i += 1;
        } else if c == '-' {
            if cls_start || cs.get(i + 1) == Some(&']') || !have_atom {
                out.push_str("\\-");
                cls_start = false;
                (have_atom, in_range) = (!in_range, false);
            } else {
                out.push('-');
                (have_atom, in_range) = (false, true);
            }
            i += 1;
        } else {
            out.push(c);
            cls_start = false;
            (have_atom, in_range) = (!in_range, false);
            i += 1;
        }
    }
    if in_cls {
        return Err(Error::new("unclosed character class '['"));
    }
    if !pending_flags.is_empty() {
        out.push_str(&pending_flags);
    }
    Ok(out)
}

fn parse_go_hex_escape(cs: &[char], i: &mut usize) -> Result<u32, Error> {
    let braced = cs.get(*i) == Some(&'{');
    *i += usize::from(braced);
    let start = *i;
    let mut val = 0;
    while let Some(d) = cs.get(*i).and_then(|c| c.to_digit(16)) {
        val = 16 * val + d;
        if val > 0x10ffff {
            return Err("hex escape exceeds Unicode max".into());
        }
        *i += 1;
        if !braced && *i == start + 2 {
            return Ok(val);
        }
    }
    if !braced || *i == start || cs.get(*i) != Some(&'}') {
        return Err("invalid hex escape".into());
    }
    *i += 1;
    Ok(val)
}

// Go permits surrogate code points in ranges, but UTF-8 input cannot contain them.
fn hex_atom(cs: &[char], i: &mut usize, class: bool, end: bool) -> Result<String, Error> {
    let v = parse_go_hex_escape(cs, i)?;
    if char::from_u32(v).is_some() {
        return Ok(format!("\\x{{{v:x}}}"));
    }
    if end {
        return Ok(r"\x{d7ff}".into());
    }
    if class && cs.get(*i) == Some(&'-') && cs.get(*i + 1) != Some(&']') {
        if cs[*i..].starts_with(&['-', '\\', 'x']) {
            let mut next = *i + 3;
            let hi = parse_go_hex_escape(cs, &mut next)?;
            if hi < v {
                return Err("invalid class range".into());
            }
            if char::from_u32(hi).is_none() {
                *i = next;
                return Ok(r"\P{Any}".into());
            }
        }
        return Ok(r"\x{e000}".into());
    }
    Ok(r"\P{Any}".into())
}

fn parse_go_unicode_prop(
    kind: char,
    cs: &[char],
    i: &mut usize,
    in_cls: bool,
    ci: bool,
) -> Result<String, Error> {
    let (raw_name, neg_caret) = if cs.get(*i) == Some(&'{') {
        *i += 1;
        let neg = cs.get(*i) == Some(&'^');
        if neg {
            *i += 1;
        }
        let start = *i;
        while *i < cs.len() && cs[*i] != '}' {
            *i += 1;
        }
        if cs.get(*i) != Some(&'}') {
            return Err(Error::new("invalid Unicode character class"));
        }
        let name: String = cs[start..*i].iter().collect();
        *i += 1;
        (name, neg)
    } else {
        let ch = *cs
            .get(*i)
            .ok_or_else(|| Error::new("truncated Unicode property escape"))?;
        *i += 1;
        (ch.to_string(), false)
    };
    let (rust_name, flip) = resolve_go_unicode_prop(&raw_name).ok_or_else(|| {
        Error::new(format!(
            "invalid Unicode character class: \\{kind}{}",
            short(&raw_name)
        ))
    })?;
    let neg = (kind == 'P') ^ neg_caret ^ flip;
    if rust_name == "Cs" {
        return Ok(if neg { r"\p{Any}" } else { r"\P{Any}" }.into());
    }
    if rust_name == "ASCII" {
        return Ok(match (neg, in_cls, ci) {
            (false, true, _) => "\\x00-\\x7F",
            (false, false, _) => "[\\x00-\\x7F]",
            (true, true, true) => "\\x{80}-\\x{017E}\\x{0180}-\\x{2129}\\x{212B}-\\x{10FFFF}",
            (true, false, true) => "(?-i:[^\\x00-\\x7F\\u{017f}\\u{212a}])",
            (true, true, false) => "\\x{80}-\\x{10FFFF}",
            (true, false, false) => "[^\\x00-\\x7F]",
        }
        .into());
    }
    // 0.8.1 uses Unicode 15.0. Later assignments were unassigned there.
    // U+1171E moved from Mn to Mc in Unicode 16.
    let body = match rust_name {
        "C" | "Cn" => format!(r"\p{{{rust_name}}}\P{{Age:15.0}}"),
        "Mn" => r"[\p{Mn}&&\p{Age:15.0}]\x{1171E}".into(),
        "Mc" => r"\p{Mc}&&\p{Age:15.0}--\x{1171E}".into(),
        "Any" => r"\p{Any}".into(),
        _ => format!(r"\p{{{rust_name}}}&&\p{{Age:15.0}}"),
    };
    Ok(format!("[{}{body}]", if neg { "^" } else { "" }))
}

fn parse_repeat_num(cs: &[char], j: &mut usize) -> Option<u32> {
    let start = *j;
    while *j < cs.len() && cs[*j].is_ascii_digit() {
        *j += 1;
    }
    if *j == start || (*j - start >= 2 && cs[start] == '0') {
        return None;
    }
    Some(
        cs[start..*j]
            .iter()
            .collect::<String>()
            .parse::<u32>()
            .unwrap_or(u32::MAX),
    )
}

/// Checks if `cs[start..]` is a valid Go RE2 repeat quantifier `{n}`, `{n,}`, `{n,m}`.
fn parse_go_repeat(cs: &[char], start: usize) -> Option<(usize, u32, Option<u32>)> {
    let mut j = start + 1;
    let min_val = parse_repeat_num(cs, &mut j)?;
    match cs.get(j) {
        Some(&'}') => Some((j, min_val, Some(min_val))),
        Some(&',') => {
            j += 1;
            if cs.get(j) == Some(&'}') {
                return Some((j, min_val, None));
            }
            let max_val = parse_repeat_num(cs, &mut j)?;
            (cs.get(j) == Some(&'}')).then_some((j, min_val, Some(max_val)))
        }
        _ => None,
    }
}

// Go limits tree height, not the number of noncapturing parentheses.
// Walk on the heap and remove deep captures before the recursive automata builder.
fn checked_pattern(raw: &str) -> Result<String, Error> {
    let translated = translate_re2(raw)?;
    let ast = AstParser::new()
        .nest_limit(u32::MAX)
        .build()
        .parse(&translated)
        .map_err(|e| Error::new(e.kind().to_string()))?;
    let mut todo = vec![(&ast, 1000u32, 1u32)];
    let mut deep = Vec::new();
    while let Some((a, limit, height)) = todo.pop() {
        if height > 1000 {
            return Err(Error::only_new("pattern exceeds tree height 1000"));
        }
        match a {
            Ast::Repetition(rep) => {
                let m = match &rep.op.kind {
                    RepetitionKind::Range(
                        RepetitionRange::Exactly(n)
                        | RepetitionRange::AtLeast(n)
                        | RepetitionRange::Bounded(_, n),
                    ) => *n,
                    _ => 1,
                };
                if m > limit {
                    return Err("invalid nested repeat size (exceeds 1000)".into());
                }
                todo.push((&rep.ast, limit.checked_div(m).unwrap_or(1000), height + 1));
            }
            Ast::Group(g) => {
                if g.is_capturing() && height > 128 {
                    deep.push(g.span.start.offset)
                }
                todo.push((&g.ast, limit, height + u32::from(g.is_capturing())));
            }
            // Go combines literal runs and alternatives of single characters into leaves.
            Ast::Concat(c) if c.asts.iter().all(|a| matches!(a, Ast::Literal(_))) => {}
            Ast::Alternation(alt)
                if alt.asts.iter().all(|a| {
                    matches!(
                        a,
                        Ast::Literal(_)
                            | Ast::Dot(_)
                            | Ast::ClassUnicode(_)
                            | Ast::ClassPerl(_)
                            | Ast::ClassBracketed(_)
                    )
                }) => {}
            Ast::Alternation(alt) => {
                todo.extend(alt.asts.iter().rev().map(|x| (x, limit, height + 1)))
            }
            Ast::Concat(c) => todo.extend(c.asts.iter().rev().map(|x| (x, limit, height + 1))),
            _ => {}
        }
    }
    if deep.is_empty() {
        return Ok(translated);
    }
    let mut out = String::new();
    let mut last = 0;
    for i in deep {
        out.push_str(&translated[last..=i]);
        out.push_str("?:");
        last = i + 1;
    }
    out.push_str(&translated[last..]);
    Ok(out)
}

fn syntax_config() -> syntax::Config {
    syntax::Config::new()
        .nest_limit(u32::MAX)
        .unicode(true)
        .utf8(true)
        .crlf(false)
        .multi_line(false)
        .dot_matches_new_line(false)
}

pub(crate) fn short(pat: &str) -> String {
    let mut chars = pat.chars();
    let head: String = chars.by_ref().take(80).collect();
    if chars.next().is_some() {
        format!("{head:?}... ({} bytes)", pat.len())
    } else {
        format!("{pat:?}")
    }
}

fn thompson_config() -> thompson::Config {
    thompson::Config::new()
        .utf8(true)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(4 << 20))
        .shrink(true)
}

/// Validate the translated syntax without expanding repeats into a byte NFA.
pub fn validate_go_regex(raw_pat: &str) -> Result<(), Error> {
    parse_hir(&checked_pattern(raw_pat)?).map(|_| ())
}

pub fn compile_pattern(raw_pat: &str, quick: bool) -> Result<CompiledPattern, Error> {
    TableMemory::new(quick).compile(raw_pat)
}

/// The memory for building tables, shared by all patterns of a policy set. A table reads text
/// fastest, but building it takes time and room, so this bounds both. Every pattern may try a small
/// table. One that needs more draws from `large`, so heavy patterns leave the tables of the others
/// alone. The result depends only on the policies, never on the speed of the computer.
pub(crate) struct TableMemory {
    small: usize,
    large: usize,
}

impl TableMemory {
    pub(crate) fn new(quick: bool) -> Self {
        let mib = if quick { 0 } else { 1 << 20 };
        Self {
            small: 48 * mib,
            large: 64 * mib,
        }
    }

    pub(crate) fn compile(&mut self, raw: &str) -> Result<CompiledPattern, Error> {
        let translated = checked_pattern(raw)?;
        let hir = parse_hir(&translated)?;
        Ok(match self.table(&prepare_for_automata(&translated), &hir) {
            Some(t) => CompiledPattern::Table(Box::new(t)),
            None => CompiledPattern::Prog(build_prog(raw, hir)?),
        })
    }

    fn table(&mut self, translated: &str, hir: &Hir) -> Option<CompiledTable> {
        const SMALL: usize = 64 << 10;
        // Reading the pattern takes as long as building 16 bytes of table for each of its steps.
        let start = cost(hir).saturating_mul(16);
        let work = 1 + branches(hir) / 32;
        let most = (self.large / 16).min(2 << 20);
        for (left, limit) in [(&mut self.small, SMALL), (&mut self.large, most)] {
            if *left < limit || limit < SMALL || start > 4 * limit {
                continue;
            }
            let (table, used) = try_compile_table(translated, limit);
            *left = left.saturating_sub(used.max(start).max(2048).saturating_mul(work));
            if table.is_some() {
                return table;
            }
        }
        None
    }
}

/// The steps of a pattern with its repeats written out.
fn cost(h: &Hir) -> usize {
    match h.kind() {
        HirKind::Literal(l) => l.0.len(),
        HirKind::Class(Class::Unicode(c)) => c.ranges().len(),
        HirKind::Repetition(r) => {
            cost(&r.sub).saturating_mul(r.max.unwrap_or(r.min.max(1)) as usize)
        }
        _ => h
            .kind()
            .subs()
            .iter()
            .map(cost)
            .fold(1, usize::saturating_add),
    }
}

/// The branches that a table follows side by side. Plain words are not counted: they share a tree.
fn branches(h: &Hir) -> usize {
    let own = match h.kind() {
        HirKind::Alternation(v) if v.iter().any(|b| !matches!(b.kind(), HirKind::Literal(_))) => {
            v.len()
        }
        _ => 0,
    };
    own + h.kind().subs().iter().map(branches).sum::<usize>()
}

/// regex-automata's unanchored prefix steps byte-by-byte, which lets (?-u:\B)
/// match between bytes of a multi-byte UTF-8 rune (whereas Go RE2 steps rune-by-rune).
/// Anchoring with \A(?s:.)*? forces UTF-8 codepoint steps for patterns using \B.
fn prepare_for_automata(translated: &str) -> String {
    if translated.contains("(?-u:\\B)") {
        format!("\\A(?s:.)*?(?:{translated})")
    } else {
        translated.to_string()
    }
}

/// Compiles a pattern to a minimized table (at most 20,000 states and 4 MiB) with at most `limit`
/// bytes of working memory. Returns the table, or `None` if it does not fit, and the memory used.
fn try_compile_table(translated: &str, limit: usize) -> (Option<CompiledTable>, usize) {
    let dfa = dense::Builder::new()
        .configure(
            dense::Config::new()
                .start_kind(regex_automata::dfa::StartKind::Unanchored)
                .match_kind(MatchKind::LeftmostFirst)
                .byte_classes(true)
                .dfa_size_limit(Some(limit))
                .determinize_size_limit(Some(limit)),
        )
        .syntax(syntax_config())
        .thompson(thompson_config())
        .build(translated);
    // The pattern was parsed before, so the only error left is a size limit.
    match dfa {
        Ok(dfa) => (minimized(&dfa), dfa.memory_usage()),
        Err(_) => (None, limit),
    }
}

fn minimized(dfa: &dense::DFA<Vec<u32>>) -> Option<CompiledTable> {
    let bc = dfa.byte_classes();
    let mut reps = Vec::new();
    let mut bmap0 = [0usize; 256];
    let mut seen = [usize::MAX; 256];
    for b in 0..=255u8 {
        let c = bc.get(b) as usize;
        if seen[c] == usize::MAX {
            seen[c] = reps.len();
            reps.push(b);
        }
        bmap0[b as usize] = seen[c];
    }
    let nc0 = reps.len();

    let start_orig = match dfa.start_state_forward(&Input::new(b"").anchored(Anchored::No)) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let mut sid_map: HashMap<StateID, u16> = HashMap::new();
    let mut q: VecDeque<(StateID, usize)> = VecDeque::new();
    // State 0 = dead, state 1 = matched (both absorbing).
    let mut trans0 = vec![vec![0u16; nc0], vec![1u16; nc0]];
    let mut eoi0 = vec![false, true];
    let start0 = if dfa.is_dead_state(start_orig) {
        0u16
    } else if dfa.is_match_state(start_orig) {
        1u16
    } else {
        sid_map.insert(start_orig, 2u16);
        q.push_back((start_orig, 2usize));
        trans0.push(vec![0; nc0]);
        eoi0.push(false);
        2u16
    };

    while let Some((osid, our)) = q.pop_front() {
        let eoi = dfa.next_eoi_state(osid);
        if dfa.is_quit_state(eoi) {
            return None;
        }
        eoi0[our] = dfa.is_match_state(eoi);
        for (ci, &rep) in reps.iter().enumerate() {
            let nsid = dfa.next_state(osid, rep);
            if dfa.is_quit_state(nsid) {
                return None;
            }
            let next = if dfa.is_dead_state(nsid) {
                0
            } else if dfa.is_match_state(nsid) {
                1
            } else if let Some(&id) = sid_map.get(&nsid) {
                id
            } else {
                let id = trans0.len();
                if id >= MAX_DFA_STATES {
                    return None;
                }
                sid_map.insert(nsid, id as u16);
                q.push_back((nsid, id));
                trans0.push(vec![0; nc0]);
                eoi0.push(false);
                id as u16
            };
            trans0[our][ci] = next;
        }
    }

    // Partition-refinement minimization, keeping 0 = dead and 1 = matched.
    let n0 = trans0.len();
    let mut part: Vec<u16> = eoi0.iter().map(|&m| u16::from(m)).collect();
    let mut nparts = 2u16;
    let mut work = 0usize;
    loop {
        work += n0 * nc0;
        if work > 20_000_000 {
            return None;
        }
        let mut smap: HashMap<(u16, Vec<u16>), u16> = HashMap::with_capacity(n0);
        let mut npart = vec![0u16; n0];
        let mut nid = 0u16;
        for s in 0..n0 {
            let sig: Vec<u16> = (0..nc0).map(|c| part[trans0[s][c] as usize]).collect();
            npart[s] = *smap.entry((part[s], sig)).or_insert_with(|| {
                let v = nid;
                nid += 1;
                v
            });
        }
        part = npart;
        if nid == nparts {
            break;
        }
        nparts = nid;
    }

    let mut remap = vec![u16::MAX; nparts as usize];
    remap[part[0] as usize] = 0;
    remap[part[1] as usize] = 1;
    let mut ns = 2u16;
    for r in &mut remap {
        if *r == u16::MAX {
            *r = ns;
            ns += 1;
        }
    }
    let num_states = ns as usize;
    let mut rep_st = vec![0usize; num_states];
    for s in 0..n0 {
        rep_st[remap[part[s] as usize] as usize] = s;
    }
    let start_state = remap[part[start0 as usize] as usize] as usize;
    let min_tr: Vec<Vec<u16>> = (0..num_states)
        .map(|s| {
            (0..nc0)
                .map(|c| remap[part[trans0[rep_st[s]][c] as usize] as usize])
                .collect()
        })
        .collect();

    // Re-merge equivalent byte columns after minimization.
    let mut cmap: HashMap<Vec<u16>, u8> = HashMap::new();
    let mut byte_class = [0u8; 256];
    let mut col_src = Vec::new();
    for b in 0..256 {
        let oc = bmap0[b];
        let col: Vec<u16> = (0..num_states).map(|s| min_tr[s][oc]).collect();
        byte_class[b] = *cmap.entry(col).or_insert_with(|| {
            let id = col_src.len() as u8;
            col_src.push(oc);
            id
        });
    }
    let num_classes = col_src.len();
    // A power-of-two stride lets the reader shift the state index.
    let stride = num_classes.max(1).next_power_of_two();
    let total_bytes = 256 + num_states * stride * 2 + num_states.div_ceil(8);
    if num_states > MAX_DFA_STATES || total_bytes > MAX_DFA_BYTES {
        return None;
    }

    let mut trans = vec![0u16; num_states * stride];
    for s in 0..num_states {
        for c in 0..num_classes {
            trans[s * stride + c] = min_tr[s][col_src[c]];
        }
    }
    let mut last = vec![0u8; num_states.div_ceil(8)];
    for s in 0..num_states {
        if eoi0[rep_st[s]] {
            last[s >> 3] |= 1u8 << (s & 7);
        }
    }
    Some(CompiledTable {
        states: num_states as u32,
        classes: num_classes as u32,
        stride: stride as u32,
        start: start_state as u32,
        byte_class,
        trans,
        last,
    })
}

pub fn compile_prog(raw_pat: &str) -> Result<CompiledProg, Error> {
    build_prog(raw_pat, parse_hir(&checked_pattern(raw_pat)?)?)
}

fn parse_hir(translated: &str) -> Result<Hir, Error> {
    ParserBuilder::new()
        .nest_limit(u32::MAX)
        .unicode(true)
        .utf8(true)
        .crlf(false)
        .multi_line(false)
        .dot_matches_new_line(false)
        .build()
        .parse(translated)
        .map_err(|e| Error::only_new(e.to_string()))
}

/// Prefix-factors alternations in an HIR tree (captures are unused for boolean matching).
/// Keep factoring bounded even for alternatives with very long common prefixes.
fn factor_hir(hir: Hir) -> Hir {
    match hir.kind() {
        HirKind::Concat(_)
        | HirKind::Capture(_)
        | HirKind::Repetition(_)
        | HirKind::Alternation(_) => {}
        _ => return hir,
    }
    match hir.into_kind() {
        HirKind::Concat(subs) => Hir::concat(subs.into_iter().map(factor_hir).collect()),
        HirKind::Capture(mut cap) => {
            cap.sub = Box::new(factor_hir(*cap.sub));
            Hir::capture(cap)
        }
        HirKind::Repetition(mut rep) => {
            rep.sub = Box::new(factor_hir(*rep.sub));
            Hir::repetition(rep)
        }
        HirKind::Alternation(alts) => {
            factor_alternation(alts.into_iter().map(factor_hir).collect(), 0)
        }
        _ => unreachable!(),
    }
}

fn flatten_concat(h: Hir) -> Vec<Hir> {
    match h.kind() {
        HirKind::Empty => Vec::new(),
        HirKind::Concat(_) => match h.into_kind() {
            HirKind::Concat(xs) => xs,
            _ => unreachable!(),
        },
        _ => vec![h],
    }
}

fn split_first_atom(h: Hir) -> Option<(Hir, Vec<Hir>)> {
    let mut seq = flatten_concat(h);
    if seq.is_empty() {
        return None;
    }
    let first = seq.remove(0);
    if let HirKind::Literal(lit) = first.kind() {
        let Ok(text) = std::str::from_utf8(&lit.0) else {
            return Some((first, seq));
        };
        let n = text.chars().next()?.len_utf8();
        if lit.0.len() > n {
            seq.insert(0, Hir::literal(lit.0[n..].to_vec()));
            return Some((Hir::literal(lit.0[..n].to_vec()), seq));
        }
    }
    Some((first, seq))
}

fn factor_alternation(alts: Vec<Hir>, depth: usize) -> Hir {
    if alts.len() <= 1 || depth == 64 {
        return Hir::alternation(alts);
    }
    let mut has_empty = false;
    let mut groups: Vec<(Hir, Vec<Vec<Hir>>)> = Vec::new();

    for alt in alts {
        match split_first_atom(alt) {
            None => has_empty = true,
            Some((head, tail)) => {
                if let Some(pos) = groups.iter().position(|(h, _)| h == &head) {
                    groups[pos].1.push(tail);
                } else {
                    groups.push((head, vec![tail]));
                }
            }
        }
    }

    let mut out: Vec<Hir> = Vec::with_capacity(groups.len() + usize::from(has_empty));
    for (head, tails) in groups {
        if tails.len() == 1 {
            let mut seq = vec![head];
            seq.extend(tails.into_iter().next().unwrap());
            out.push(Hir::concat(seq));
        } else {
            let tail_hirs: Vec<Hir> = tails.into_iter().map(Hir::concat).collect();
            let factored_tail = factor_alternation(tail_hirs, depth + 1);
            out.push(Hir::concat(vec![head, factored_tail]));
        }
    }
    if has_empty {
        out.push(Hir::empty());
    }
    Hir::alternation(out)
}

fn build_prog(raw: &str, hir: Hir) -> Result<CompiledProg, Error> {
    let mut p = CompiledProg {
        insts: vec![inst(TG_I_MATCH, 0, 0, 0)],
        sets: Vec::new(),
        anchored: u32::from(hir.properties().look_set_prefix().contains(Look::Start)),
        start: 0,
    };
    p.start = p
        .emit(&factor_hir(hir), 0)
        .map_err(|e| e.at(format!("pattern {}", short(raw))))?;
    Ok(p)
}

impl CompiledProg {
    fn push(&mut self, x: TgInst) -> Result<u32, Error> {
        let pc = self.insts.len() as u32;
        if pc >= TG_MAX_PROG {
            return Err(Error::only_new(format!(
                "needs more than {TG_MAX_PROG} steps"
            )));
        }
        self.insts.push(x);
        Ok(pc)
    }

    // Compile backwards. Each fragment already knows its continuation.
    fn emit(&mut self, h: &Hir, mut next: u32) -> Result<u32, Error> {
        match h.kind() {
            HirKind::Empty => Ok(next),
            HirKind::Literal(lit) => {
                let text = std::str::from_utf8(&lit.0)
                    .map_err(|_| Error::only_new("invalid UTF-8 literal"))?;
                for c in text.chars().rev() {
                    next = self.push(inst(TG_I_RANGE, c as u32, c as u32, next))?;
                }
                Ok(next)
            }
            HirKind::Class(c) => {
                let ranges: Vec<u32> = match c {
                    Class::Unicode(u) => u
                        .iter()
                        .flat_map(|r| [r.start() as u32, r.end() as u32])
                        .collect(),
                    Class::Bytes(b) => b
                        .iter()
                        .flat_map(|r| [r.start() as u32, r.end() as u32])
                        .collect(),
                };
                match ranges.as_slice() {
                    [] => self.push(inst(TG_I_FAIL, 0, 0, 0)),
                    &[a, b] => self.push(inst(TG_I_RANGE, a, b, next)),
                    _ => {
                        let n = ranges.len() as u32 / 2;
                        let id = self
                            .sets
                            .iter()
                            .position(|s| *s == ranges)
                            .unwrap_or_else(|| {
                                self.sets.push(ranges);
                                self.sets.len() - 1
                            });
                        self.push(inst(TG_I_SET, id as u32, n, next))
                    }
                }
            }
            HirKind::Look(l) => {
                let kind = match l {
                    Look::Start => TG_LOOK_START,
                    Look::End => TG_LOOK_END,
                    Look::StartLF => TG_LOOK_LINE_START,
                    Look::EndLF => TG_LOOK_LINE_END,
                    Look::WordAscii => TG_LOOK_WORD,
                    Look::WordAsciiNegate => TG_LOOK_NOT_WORD,
                    _ => return Err(Error::only_new(format!("unsupported look assertion {l:?}"))),
                };
                self.push(inst(TG_I_LOOK, kind, 0, next))
            }
            HirKind::Capture(c) => self.emit(&c.sub, next),
            HirKind::Concat(parts) => {
                for sub in parts.iter().rev() {
                    next = self.emit(sub, next)?;
                }
                Ok(next)
            }
            HirKind::Alternation(alts) => {
                let mut start = self.emit(&alts[0], next)?;
                for sub in &alts[1..] {
                    let other = self.emit(sub, next)?;
                    start = self.push(inst(TG_I_SPLIT, start, other, 0))?;
                }
                Ok(start)
            }
            HirKind::Repetition(r) => {
                if let Some(max) = r.max {
                    let end = next;
                    for _ in r.min..max {
                        let sub = self.emit(&r.sub, next)?;
                        next = self.push(inst(TG_I_SPLIT, sub, end, 0))?;
                    }
                } else {
                    let branch = self.push(inst(TG_I_SPLIT, 0, next, 0))?;
                    let sub = self.emit(&r.sub, branch)?;
                    self.insts[branch as usize].a = sub;
                    next = branch;
                }
                for _ in 0..r.min {
                    next = self.emit(&r.sub, next)?;
                }
                Ok(next)
            }
        }
    }
}

/// Evaluates a compiled DFA table against UTF-8 bytes (for compiler self-tests against Go).
pub fn eval_table(t: &CompiledTable, input: &[u8]) -> bool {
    let mut s = t.start as usize;
    let stride = t.stride as usize;
    for &b in input {
        if s <= 1 {
            break;
        }
        let c = t.byte_class[b as usize] as usize;
        s = t.trans[s * stride + c] as usize;
    }
    ((t.last[s >> 3] >> (s & 7)) & 1) != 0
}

fn check_look(kind: u32, input: &[u8], pos: usize) -> bool {
    let is_w = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    match kind {
        TG_LOOK_START => pos == 0,
        TG_LOOK_END => pos == input.len(),
        TG_LOOK_LINE_START => pos == 0 || input[pos - 1] == b'\n',
        TG_LOOK_LINE_END => pos == input.len() || input[pos] == b'\n',
        TG_LOOK_WORD | TG_LOOK_NOT_WORD => {
            let prev = pos > 0 && is_w(input[pos - 1]);
            let curr = pos < input.len() && is_w(input[pos]);
            (prev != curr) == (kind == TG_LOOK_WORD)
        }
        _ => false,
    }
}

/// Evaluates a compiled Thompson NFA program against UTF-8 bytes (for compiler self-tests).
pub fn eval_prog(p: &CompiledProg, input: &[u8]) -> bool {
    let mut repaired = String::new();
    let text = std::str::from_utf8(input).unwrap_or_else(|_| {
        for chunk in input.utf8_chunks() {
            repaired.push_str(chunk.valid());
            repaired.extend(chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
        }
        &repaired
    });
    let input = text.as_bytes();
    let n = p.insts.len();
    let (mut curr, mut next, mut seen, mut stack) = (
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        vec![0u32; n],
        Vec::with_capacity(n),
    );
    let mut gen = 1u32;
    let mut add = |start: u32, pos: usize, gen: u32, list: &mut Vec<u32>| -> bool {
        stack.clear();
        stack.push(start);
        while let Some(pc) = stack.pop() {
            let idx = pc as usize;
            if seen[idx] == gen {
                continue;
            }
            seen[idx] = gen;
            let inst = p.insts[idx];
            match inst.op {
                TG_I_MATCH => return true,
                TG_I_SPLIT => stack.extend([inst.b, inst.a]),
                TG_I_LOOK if check_look(inst.a, input, pos) => stack.push(inst.next),
                TG_I_RANGE | TG_I_SET => list.push(pc),
                _ => {}
            }
        }
        false
    };

    if add(p.start, 0, gen, &mut curr) {
        return true;
    }
    for (pos, ch) in text.char_indices() {
        let end = pos + ch.len_utf8();
        let ch = ch as u32;
        gen += 1;
        next.clear();
        for &pc in &curr {
            let inst = p.insts[pc as usize];
            let fits = if inst.op == TG_I_SET {
                p.sets[inst.a as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .any(|r| (r[0]..=r[1]).contains(&ch))
            } else {
                (inst.a..=inst.b).contains(&ch)
            };
            if fits && add(inst.next, end, gen, &mut next) {
                return true;
            }
        }
        if p.anchored == 0 && add(p.start, end, gen, &mut next) {
            return true;
        }
        std::mem::swap(&mut curr, &mut next);
        if curr.is_empty() && p.anchored != 0 {
            break;
        }
    }
    false
}
