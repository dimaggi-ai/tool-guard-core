//! Minimal Go-compatible flag parser (`-flag`, `--flag`, `-flag=val`, `-flag val`).

use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub enum FlagValue {
    Bool(bool),
    String(String),
    Int(i64),
    Float(f64),
    List(Vec<String>),
}

#[derive(Debug)]
pub struct ParsedFlags {
    values: BTreeMap<&'static str, FlagValue>,
    pub positional: Vec<String>,
}

impl ParsedFlags {
    pub fn get_bool(&self, name: &str) -> bool {
        match self.values.get(name) {
            Some(FlagValue::Bool(v)) => *v,
            _ => false,
        }
    }

    pub fn get_str(&self, name: &str) -> &str {
        match self.values.get(name) {
            Some(FlagValue::String(v)) => v.as_str(),
            _ => "",
        }
    }

    pub fn get_int(&self, name: &str) -> i64 {
        match self.values.get(name) {
            Some(FlagValue::Int(v)) => *v,
            _ => 0,
        }
    }

    pub fn get_float(&self, name: &str) -> f64 {
        match self.values.get(name) {
            Some(FlagValue::Float(v)) => *v,
            _ => 0.0,
        }
    }

    pub fn get_list(&self, name: &str) -> &[String] {
        match self.values.get(name) {
            Some(FlagValue::List(v)) => v.as_slice(),
            _ => &[],
        }
    }
}

#[derive(Debug)]
pub enum ParseOutcome {
    Ok(ParsedFlags),
    Help,
    Err(String),
}

pub struct FlagSet {
    name: &'static str,
    specs: BTreeMap<&'static str, (FlagValue, &'static str)>,
}

impl FlagSet {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            specs: BTreeMap::new(),
        }
    }

    fn add(mut self, name: &'static str, default: FlagValue, usage: &'static str) -> Self {
        self.specs.insert(name, (default, usage));
        self
    }

    pub fn string(self, name: &'static str, default: &str, usage: &'static str) -> Self {
        self.add(name, FlagValue::String(default.into()), usage)
    }

    pub fn bool(self, name: &'static str, default: bool, usage: &'static str) -> Self {
        self.add(name, FlagValue::Bool(default), usage)
    }

    pub fn int(self, name: &'static str, default: i64, usage: &'static str) -> Self {
        self.add(name, FlagValue::Int(default), usage)
    }

    pub fn float(self, name: &'static str, default: f64, usage: &'static str) -> Self {
        self.add(name, FlagValue::Float(default), usage)
    }

    pub fn repeatable(self, name: &'static str, usage: &'static str) -> Self {
        self.add(name, FlagValue::List(Vec::new()), usage)
    }

    pub fn plugins(self) -> Self {
        self.repeatable("plugin", "plug-in NAME=PATH, repeat for different names")
    }

    pub fn policy(self) -> Self {
        self.plugins()
            .string("policy", "", "single policy YAML")
            .string(
                "policy-dir",
                "",
                "folder of YAML policies instead of -policy",
            )
    }

    pub fn options(&self, args: &[String]) -> Result<ParsedFlags, i32> {
        match self.parse(args) {
            ParseOutcome::Ok(p) => Ok(p),
            ParseOutcome::Help => {
                eprint!("{}", self.usage_text());
                Err(0)
            }
            ParseOutcome::Err(e) => {
                eprintln!("{}: {e}\n{}", self.name, self.usage_text());
                Err(2)
            }
        }
    }

    pub fn usage_text(&self) -> String {
        let mut out = format!("Usage of {}:\n", self.name);
        for (name, (default, usage)) in &self.specs {
            let ty = match default {
                FlagValue::Bool(_) => "",
                FlagValue::String(_) => " string",
                FlagValue::Int(_) => " int",
                FlagValue::Float(_) => " float",
                FlagValue::List(_) => " value",
            };
            out.push_str(&format!("  -{name}{ty}\n    \t{usage}\n"));
        }
        out
    }

    pub fn parse(&self, args: &[String]) -> ParseOutcome {
        let mut values: BTreeMap<&'static str, FlagValue> = BTreeMap::new();
        for (&name, (default, _)) in &self.specs {
            values.insert(name, default.clone());
        }

        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg.len() < 2 || !arg.starts_with('-') {
                break;
            }
            if arg == "--" {
                i += 1;
                break;
            }
            let trimmed = if let Some(rest) = arg.strip_prefix("--") {
                rest
            } else {
                &arg[1..]
            };
            if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('=') {
                return ParseOutcome::Err(format!("bad flag syntax: {arg}"));
            }
            let (name, eq_val) = match trimmed.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (trimmed, None),
            };
            if name == "h" || name == "help" {
                return ParseOutcome::Help;
            }
            let Some(value) = values.get_mut(name) else {
                return ParseOutcome::Err(format!("flag provided but not defined: -{name}"));
            };
            i += 1;
            if let FlagValue::Bool(b) = value {
                let raw = eq_val.unwrap_or("true");
                let Some(flag) = parse_go_bool(raw) else {
                    return ParseOutcome::Err(format!(
                        "invalid boolean value {raw:?} for -{name}: parse error"
                    ));
                };
                *b = flag;
                continue;
            }
            let raw = if let Some(v) = eq_val {
                v
            } else if let Some(v) = args.get(i) {
                i += 1;
                v.as_str()
            } else {
                return ParseOutcome::Err(format!("flag needs an argument: -{name}"));
            };
            match value {
                FlagValue::String(s) => *s = raw.to_owned(),
                FlagValue::List(list) => list.push(raw.to_owned()),
                FlagValue::Int(n) => match parse_go_int(raw) {
                    Some(i) => *n = i,
                    None => return invalid_number(name, raw),
                },
                FlagValue::Float(n) => match raw.parse() {
                    Ok(f) => *n = f,
                    Err(_) => return invalid_number(name, raw),
                },
                FlagValue::Bool(_) => unreachable!(),
            }
        }

        let positional = args[i..].to_vec();
        ParseOutcome::Ok(ParsedFlags { values, positional })
    }
}

fn invalid_number(name: &str, raw: &str) -> ParseOutcome {
    ParseOutcome::Err(format!(
        "invalid value {raw:?} for flag -{name}: parse error"
    ))
}

fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn parse_go_int(s: &str) -> Option<i64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(neg_hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(neg_hex, 16)
            .ok()
            .and_then(i64::checked_neg)
    } else {
        s.parse::<i64>().ok()
    }
}
