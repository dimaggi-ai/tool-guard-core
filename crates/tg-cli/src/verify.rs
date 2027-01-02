//! `tg verify` command: replay a JSONL audit chain (including rotated siblings).

use std::path::Path;

use tg_audit::verify_file;

use crate::flags::FlagSet;

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("verify").string(
        "file",
        "",
        "Path to decisions.jsonl (rotated siblings <file>.1, <file>.2, ... are auto-included in reverse order so the oldest comes first)",
    );

    let parsed = match fs_spec.options(args) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let file_path = parsed.get_str("file");
    if file_path.is_empty() {
        eprintln!("verify: -file is required");
        return 2;
    }

    let report = match verify_file(Path::new(file_path)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("verify: {e}");
            return 1;
        }
    };

    match serde_json::to_string_pretty(&report) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("verify: encode: {e}");
            return 1;
        }
    }

    if !report.intact {
        return 5;
    }
    0
}
