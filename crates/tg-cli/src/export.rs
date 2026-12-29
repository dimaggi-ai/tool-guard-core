//! `tg export` command: verify and stream filtered JSONL audit records.

use std::io;
use std::path::Path;

use tg_audit::{export_file, ExportFilter};

use crate::flags::{FlagSet, ParseOutcome};

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("export")
        .string(
            "file",
            "",
            "path to decisions.jsonl; rotated siblings are included oldest-first",
        )
        .string("format", "jsonl", "output format (jsonl)")
        .string(
            "since",
            "",
            "include records at or after this RFC3339 timestamp",
        )
        .string("until", "", "include records before this RFC3339 timestamp")
        .repeatable(
            "policy",
            "exact policy_id to include; repeat or comma-separate for OR",
        )
        .repeatable(
            "action",
            "exact action_taken to include; repeat or comma-separate for OR",
        );

    let parsed = match fs_spec.parse(args) {
        ParseOutcome::Ok(p) => p,
        ParseOutcome::Help => {
            eprint!("{}", fs_spec.usage_text());
            return 2;
        }
        ParseOutcome::Err(e) => {
            eprintln!("export: {e}");
            eprint!("{}", fs_spec.usage_text());
            return 2;
        }
    };

    let file_path = parsed.get_str("file");
    if file_path.is_empty() {
        eprintln!("export: -file is required");
        return 2;
    }
    if !parsed.positional.is_empty() {
        eprintln!(
            "export: unexpected positional arguments: {:?}",
            parsed.positional
        );
        return 2;
    }

    let format = parsed.get_str("format");
    if !format.trim().eq_ignore_ascii_case("jsonl") {
        eprintln!("export: unsupported -format {format:?} (supported: jsonl)");
        return 2;
    }

    let since = parsed.get_str("since");
    let until = parsed.get_str("until");
    let filter = match ExportFilter::parse(
        if since.is_empty() { None } else { Some(since) },
        if until.is_empty() { None } else { Some(until) },
        parsed.get_list("policy"),
        parsed.get_list("action"),
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("export: {e}");
            return 2;
        }
    };

    let mut stdout = io::stdout().lock();
    if let Err(e) = export_file(Path::new(file_path), &filter, &mut stdout) {
        eprintln!("export: {e}");
        return 1;
    }
    0
}
