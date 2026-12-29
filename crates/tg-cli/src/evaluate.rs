//! `tg evaluate` command: evaluate one call envelope JSON against a policy set.

use std::fs;

use tg_engine::ActionTaken;

use crate::common::{format_evaluation_result_json, Input};
use crate::flags::FlagSet;

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("evaluate")
        .string("call", "", "Path to tool-call JSON")
        .string("mode", "enforcement", "shadow | enforcement");

    let input = match Input::parse("evaluate", fs_spec, args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let call_path = input.flags.get_str("call");
    let call_bytes = match fs::read(call_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("evaluate: {call_path}: {e}");
            return 1;
        }
    };

    // Go json.Unmarshal accepts "null" as zero ActionEnvelope; map pure null to empty object.
    let eval_bytes: &[u8] = if call_bytes.trim_ascii() == b"null" {
        b"{}"
    } else {
        &call_bytes
    };

    let outcome = match input.engine.decide("envelope", eval_bytes, input.mode) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("evaluate: {call_path}: {e}");
            return 1;
        }
    };

    println!("{}", format_evaluation_result_json(&outcome));
    match outcome.action_taken {
        ActionTaken::Denied => 3,
        ActionTaken::Escalated => 4,
        _ => 0,
    }
}
