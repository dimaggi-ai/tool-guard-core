//! Replay the recorded calls without the reference executable.
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tg_policy::{compile, load_file, system_policies, PluginConfig, Protection, Settings};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|p| p.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    paths.sort();
    assert!(!paths.is_empty());
    paths
}

#[test]
fn golden() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let data = root.join("testdata");
    let dir = std::env::temp_dir().join(format!("tg-golden-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _scratch = Scratch(dir.clone());
    fs::create_dir_all(dir.join("other/sub")).unwrap();
    for (link, target) in [("approved", "other"), ("link", "other/sub")] {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, dir.join(link)).unwrap();
        // Windows lets every user create a junction, but not a symbolic link.
        #[cfg(windows)]
        assert!(Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([dir.join(link), dir.join(target.replace('/', "\\"))])
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success());
    }
    assert!(Command::new("make")
        .current_dir(root.join("engine"))
        .args(["-s", "-j3", "CFLAGS=-O0"])
        .arg(format!("BUILD={}", dir.display()))
        .arg(format!("{}/tg-batch", dir.display()))
        .status()
        .unwrap()
        .success());
    // Absolute paths in the link cases depend on the temporary directory.
    let escaped = serde_json::to_string(&dir).unwrap();
    let expand = |s: &str| s.replace("/__golden__", &escaped[1..escaped.len() - 1]);
    let mut groups = BTreeMap::new();
    let mut names = std::collections::BTreeSet::new();
    let mut rejected = 0;
    let mut accepted = 0;
    let mut options = 0;
    for file in files(&data.join("engine/golden"), "jsonl") {
        let option = file
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("option-");
        let mut decisions = std::collections::BTreeSet::new();
        for line in fs::read_to_string(&file).unwrap().lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            let paths: Vec<String> = serde_json::from_value(row["policies"].clone()).unwrap();
            assert!(
                names.insert(row["name"].as_str().unwrap().to_owned()),
                "duplicate {}",
                row["name"]
            );
            if file.ends_with("accepted.jsonl") {
                assert!(row["reason"].as_str().is_some_and(|s| !s.is_empty()));
                assert!(row["was"].is_object());
                assert_ne!(row["was"], row["expect"]);
                accepted += 1;
            }
            if row["expect"]["error"] == "policy" {
                let err = load_file(&root.join(&paths[0])).unwrap_err().to_string();
                assert!(err.contains("plain scalar cannot start"), "{err}");
                rejected += 1;
                continue;
            }
            let mode = row["mode"].as_str().unwrap().to_owned();
            assert!(matches!(mode.as_str(), "enforcement" | "shadow"));
            if option {
                options += 1;
                decisions.insert(row["expect"]["decision"].as_str().unwrap().to_owned());
            }
            groups
                .entry((paths, mode, "envelope"))
                .or_insert_with(Vec::new)
                .push(row);
        }
        if option {
            assert!(
                decisions.contains("allowed") && decisions.contains("denied"),
                "{}",
                file.display()
            );
        }
    }
    assert!(options >= 1500);
    assert!(accepted >= 115);
    assert!(rejected >= 5);
    let hooks = files(&data.join("hookconformance"), "json");
    assert_eq!(hooks.len(), 11);
    for file in hooks {
        let h: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        let agent = match h["harness"].as_str().unwrap().split('-').next().unwrap() {
            "claude" => "claude",
            "codex" => "codex",
            "antigravity" => "antigravity",
            s => panic!("{s}"),
        };
        let path = h["hook_args"]
            .as_array()
            .unwrap()
            .windows(2)
            .find(|w| w[0] == "-protect-path")
            .unwrap()[1]
            .as_str()
            .unwrap();
        groups
            .entry((vec![path.to_string()], "enforcement".into(), agent))
            .or_default()
            .push(json!({"name":h["name"],"call":h["payload"].to_string(),"expect":h["expect"]}));
    }
    // These historical results are still checked against the original conformance
    // decisions. The current compiler must reject the retired field explicitly.
    let retired = fs::read_to_string(data.join("engine/retired.jsonl")).unwrap();
    let mut snapshots = std::collections::BTreeSet::new();
    for line in retired.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let name = row["name"].as_str().unwrap();
        let case = name.split_once('-').map_or(name, |(_, n)| n);
        let fixture: Value = serde_json::from_slice(
            &fs::read(data.join("conformance").join(format!("{case}.json"))).unwrap(),
        )
        .unwrap();
        for k in ["decision", "action_taken"] {
            assert_eq!(fixture["expect"][k], row["expect"][k], "{name}");
        }
        assert_eq!(
            serde_json::from_str::<Value>(row["call"].as_str().unwrap()).unwrap(),
            fixture["envelope"]
        );
        let path = row["policies"][0].as_str().unwrap();
        if path.starts_with("testdata/") && snapshots.insert(path.to_owned()) {
            let p = load_file(&root.join(path)).unwrap();
            let err = compile(&[p], &[], &Settings::default(), true).unwrap_err();
            assert!(err.to_string().contains("reversibility"), "{err}");
        }
    }
    assert_eq!(snapshots.len(), 4);
    let mut failed = 0;
    let mut count = 0;
    let mut settings = Settings {
        windows_paths: cfg!(windows),
        ..Settings::default()
    };
    // No classifier service in these tests. Missing and ill-typed prompts must fail closed.
    settings.plugins.push(PluginConfig {
        name: "llm-classify".into(),
        path: dir.join("absent").to_str().unwrap().into(),
        sha256: "0".repeat(64),
        env: vec![],
        time_ms: 10,
        max_output: 256,
    });
    // Reuse compiled rules only for byte-identical inputs across snapshots and modes.
    let mut cache = BTreeMap::new();
    for ((paths, mode, agent), rows) in groups {
        let key = if agent == "envelope" {
            paths
                .iter()
                .map(|p| fs::read(root.join(p)).unwrap())
                .collect::<Vec<_>>()
        } else {
            vec![]
        };
        let rules = dir.join("rules");
        let bytes = cache
            .entry((
                key,
                if agent == "envelope" {
                    vec![]
                } else {
                    paths.clone()
                },
            ))
            .or_insert_with(|| {
                let (policies, system) = if agent == "envelope" {
                    (
                        paths
                            .iter()
                            .map(|p| {
                                let text = fs::read_to_string(root.join(p)).unwrap();
                                let pol = tg_policy::parse_policy_str(&expand(&text), p).unwrap();
                                tg_policy::validate_policy(&pol).unwrap();
                                pol
                            })
                            .collect::<Vec<_>>(),
                        vec![],
                    )
                } else {
                    (
                        vec![],
                        system_policies(
                            &Protection {
                                paths,
                                ..Protection::default()
                            },
                            &[],
                        )
                        .unwrap(),
                    )
                };
                compile(&policies, &system, &settings, true).unwrap()
            });
        fs::write(&rules, bytes).unwrap();
        let mut input = String::new();
        for row in &rows {
            let call = row["call"].as_str().unwrap();
            if let Some(bytes) = row["content_size"].as_u64() {
                let (before, after) = call.split_once("@content@").unwrap();
                input.push_str(before);
                input.push_str(&"a".repeat(bytes as usize));
                input.push_str(after);
            } else {
                input.push_str(&expand(call));
            }
            if let Some(n) = row["pad_to"].as_u64() {
                input.extend(std::iter::repeat_n(' ', n as usize - call.len()));
            }
            input.push('\n');
        }
        // A file avoids blocking on a full stdout pipe while writing a batch.
        let calls = dir.join("calls");
        fs::write(&calls, input).unwrap();
        let output = Command::new(dir.join("tg-batch"))
            .current_dir(&dir)
            .arg(rules)
            .args(["-mode", &mode, "-agent", agent])
            .stdin(Stdio::from(fs::File::open(calls).unwrap()))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(rows.len(), text.lines().count());
        for (row, line) in rows.iter().zip(text.lines()) {
            count += 1;
            let actual: Value = serde_json::from_str(line).unwrap();
            let expected = &row["expect"];
            let ok = if agent == "envelope" {
                expected == &actual
            } else {
                matches!(
                    (
                        expected["decision"].as_str(),
                        actual["action_taken"].as_str()
                    ),
                    (Some("allow"), Some("allowed")) | (Some("deny"), Some("denied"))
                ) && (expected.get("cites").is_none()
                    || actual["matched"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| r.as_str().unwrap().ends_with("/protected-file")))
            };
            if !ok {
                failed += 1;
                if failed <= 10 {
                    eprintln!(
                        "{}\ncall {}\nexpected {}\nactual {}",
                        row["name"], row["call"], expected, actual
                    );
                }
            }
        }
    }
    eprintln!("{count} calls, {failed} differences");
    assert_eq!(failed, 0);
}
