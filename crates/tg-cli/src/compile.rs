//! `tg compile` command: compile YAML policy files/directories into a `.tgp` rules file.

use std::fs;
use std::path::Path;

use tg_engine::Engine;
use tg_policy::format::ParsedFile;
use tg_policy::{
    compile, load_dir, load_file, system_policies, validate_policy_set, PolicyMode, Protection,
};

use crate::common::{failure, settings};
use crate::flags::{FlagSet, ParseOutcome};

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("compile")
        .plugins()
        .bool(
            "quick",
            false,
            "use the second pattern method for all patterns (fast compile)",
        )
        .bool("shadow", false, "set default caller mode to shadow")
        .bool(
            "watch",
            false,
            "watch-only mode (log everything, never block)",
        )
        .bool(
            "compat",
            false,
            "use 0.8.1 compatibility lists in system policies",
        )
        .bool(
            "unknown-tools-deny",
            false,
            "deny tools not listed in any approved enforcement policy",
        )
        .repeatable(
            "protect-path",
            "path prefix denied before policy eval; repeat for multiple paths",
        )
        .string(
            "home",
            "",
            "home directory for ~/ expansion in shell commands",
        )
        .bool("dump", false, "dump the compiled file sections to stdout")
        .string("o", "", "output .tgp file path");

    let parsed = match fs_spec.parse(args) {
        ParseOutcome::Ok(p) => p,
        ParseOutcome::Help => {
            eprintln!("usage: tg compile [-plugin NAME=PATH]... [-quick] [-shadow] [-watch] [-compat] [-unknown-tools-deny] [-protect-path PATH]... [-home DIR] [-dump] -o OUT.tgp POLICY...");
            eprint!("{}", fs_spec.usage_text());
            return 0;
        }
        ParseOutcome::Err(e) => {
            eprintln!("compile: {e}");
            eprint!("{}", fs_spec.usage_text());
            return 2;
        }
    };

    build(&parsed).err().unwrap_or(0)
}

fn build(parsed: &crate::flags::ParsedFlags) -> Result<(), i32> {
    let quick = parsed.get_bool("quick");
    let shadow = parsed.get_bool("shadow");
    let watch = parsed.get_bool("watch");
    let compat = parsed.get_bool("compat");
    let unknown_tools = parsed.get_bool("unknown-tools-deny");
    let dump = parsed.get_bool("dump");
    let home = parsed.get_str("home");
    let out_path = parsed.get_str("o");

    let protect_paths = crate::hook::collect_protect_paths(parsed);
    if parsed.positional.is_empty() && protect_paths.is_empty() && !unknown_tools {
        eprintln!("compile: at least one policy file or directory is required");
        return Err(2);
    }
    if out_path.is_empty() && !dump {
        eprintln!("compile: -o OUT.tgp is required");
        return Err(2);
    }

    let mut policies = Vec::new();
    for raw in &parsed.positional {
        let path = Path::new(raw);
        let loaded = if path.is_dir() {
            load_dir(path)
        } else {
            load_file(path).map(|p| vec![p])
        };
        policies.extend(loaded.map_err(|e| {
            let msg = e.to_string();
            if msg.starts_with(&format!("{raw}:")) {
                failure("compile", 1, msg)
            } else {
                failure("compile", 1, format!("{raw}: {msg}"))
            }
        })?);
    }
    let error = |e: tg_policy::Error| failure("compile", 1, e);
    validate_policy_set(&policies).map_err(error)?;

    let prot = Protection {
        paths: protect_paths,
        unknown_tools,
        compat,
        ..Protection::default()
    };
    let system = system_policies(&prot, &policies).map_err(error)?;
    let mut settings = settings(if shadow {
        PolicyMode::Shadow
    } else {
        PolicyMode::Enforcement
    });
    settings.plugins =
        crate::common::plugins(parsed, &policies).map_err(|e| failure("compile", 2, e))?;
    settings.watch = watch;
    if !home.is_empty() {
        settings.home = home.to_string();
        settings.shell_home = home.to_string();
    }

    let bytes = compile(&policies, &system, &settings, quick).map_err(error)?;
    // Verify compiled output with both the format checker and the C engine before writing.
    let view = ParsedFile::open(&bytes)
        .map_err(|e| failure("compile", 1, format!("internal format check failed: {e}")))?;
    Engine::open(bytes.clone())
        .map_err(|e| failure("compile", 1, format!("engine rejected compiled rules: {e}")))?;
    if dump {
        let text = view
            .dump()
            .map_err(|e| failure("compile", 1, format!("dump: {e}")))?;
        print!("{text}");
    }
    if !out_path.is_empty() {
        fs::write(out_path, &bytes)
            .map_err(|e| failure("compile", 1, format!("write {out_path}: {e}")))?;
    }
    Ok(())
}
