#![forbid(unsafe_code)]

//! Tool Guard Core CLI (`tg`).

mod apply;
mod benchmark;
mod common;
mod compile;
mod coverage;
mod evaluate;
mod export;
mod flags;
mod hook;
mod install;
mod lint;
mod protect;
mod simulate;
mod test;
mod verify;
mod version;

use std::env;
use std::process;

const USAGE: &str = "tg - Tool Guard Core CLI

Usage:
  tg evaluate  (-policy-dir DIR | -policy POLICY.yaml) -call CALL.json [-mode shadow|enforcement]
  tg simulate  (-policy-dir DIR | -policy POLICY.yaml) -calls CALLS.jsonl
  tg coverage  (-policy-dir DIR | -policy POLICY.yaml) -calls CALLS.jsonl
  tg hook      (-policy-dir DIR | -policy POLICY.yaml) [-protect-self] [-fail-closed-tools ...]
  tg verify    -file DECISIONS.jsonl
  tg export    -file DECISIONS.jsonl [-format jsonl] [-since RFC3339] [-until RFC3339] [-policy ID] [-action ACTION]
  tg lint      -policy POLICY.yaml
  tg benchmark [-trials N]
  tg compile   [-quick] [-shadow] -o OUT.tgp POLICY...
  tg test      FILE...
  tg apply [-dir DIR] [-dry-run]
  tg rollback [-dir DIR]
  tg protect AGENT [-apply] [-config FILE] [-dir DIR] [-tg FILE] [-policy FILE]
  tg status [AGENT] [-config FILE] [-dir DIR]
  tg upgrade [claude] [-policy PATH] [-undo] [-apply] [-config FILE]
  tg unprotect AGENT [-apply] [-config FILE]
  tg version

For compile, evaluate, simulate, coverage, benchmark and hook, use
-plugin NAME=PATH once per program before any positional arguments.

Run \"tg <verb> -h\" for verb-specific flags.
";

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprint!("{USAGE}");
        process::exit(2);
    }
    let verb = args[1].as_str();
    let rest = &args[2..];
    let code = match verb {
        "apply" => apply::run("apply", rest),
        "rollback" => apply::run("rollback", rest),
        "protect" => protect::run("protect", rest),
        "unprotect" => protect::run("unprotect", rest),
        "status" => protect::run("status", rest),
        "upgrade" => protect::run("upgrade", rest),
        "evaluate" => evaluate::run(rest),
        "simulate" => simulate::run(rest),
        "coverage" => coverage::run(rest),
        "hook" => hook::run(rest),
        "verify" => verify::run(rest),
        "export" => export::run(rest),
        "lint" => lint::run(rest),
        "benchmark" => benchmark::run(rest),
        "compile" => compile::run(rest),
        "test" => test::run(rest),
        "version" | "-version" | "--version" => version::run(),
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            0
        }
        _ => {
            eprint!("tg: unknown verb {verb:?}\n{USAGE}");
            2
        }
    };
    process::exit(code);
}
