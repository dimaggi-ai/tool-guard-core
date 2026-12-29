//! Every case in testdata/conformance through `tg evaluate`, with the policy files of this checkout.
use serde_json::Value;
use std::{fs, path::Path, process::Command};

#[test]
fn conformance() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/conformance");
    let calls = std::env::temp_dir().join(format!("tg-conformance-{}", std::process::id()));
    fs::create_dir(&calls).unwrap();
    let (mut count, mut wrong) = (0, vec![]);
    for file in fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()) {
        if file.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let case: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        let call = calls.join(file.file_name().unwrap());
        fs::write(&call, case["envelope"].to_string()).unwrap();
        let mut tg = Command::new(env!("CARGO_BIN_EXE_tg"));
        tg.args(["evaluate", "-mode", case["mode"].as_str().unwrap(), "-call"])
            .arg(&call);
        if let Some(files) = case["policy_files"].as_array() {
            let set = calls.join("set");
            fs::create_dir(&set).unwrap();
            for (i, file) in files.iter().enumerate() {
                fs::copy(
                    dir.join(file.as_str().unwrap()),
                    set.join(format!("{i}.yaml")),
                )
                .unwrap();
            }
            tg.arg("-policy-dir").arg(set);
        } else {
            tg.arg("-policy")
                .arg(dir.join(case["policy_file"].as_str().unwrap()));
        }
        let out = tg.output().unwrap();
        let got: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let ids = |v: &Value| {
            let mut ids: Vec<_> = v
                .as_array()
                .into_iter()
                .flatten()
                .map(|x| x.to_string())
                .collect();
            ids.sort();
            ids
        };
        let matched: Value = got["rule_results"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["matched"] == true)
            .map(|r| r["rule_id"].clone())
            .collect();
        let want = &case["expect"];
        if got["decision"] != want["decision"]
            || got["action_taken"] != want["action_taken"]
            || !want["matched_rule_ids"].is_null()
                && ids(&matched) != ids(&want["matched_rule_ids"])
        {
            let error = String::from_utf8_lossy(&out.stderr);
            wrong.push(format!(
                "{}: want {want}, got {} {} {matched} {error}",
                case["name"], got["decision"], got["action_taken"]
            ));
        }
        count += 1;
    }
    let _ = fs::remove_dir_all(&calls);
    assert!(
        wrong.is_empty(),
        "{} of {count} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(count >= 90, "{count} cases");
}
