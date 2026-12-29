//! Unit tests for `llm-classify` (Ollama, System One, SSRF, URL validation, parsers).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::handle_request_bytes;
use crate::ollama::parse_classify_json;
use crate::ssrf::{self, is_public_unicast, validate_image_fetch_url};
use crate::systemone::{
    check_no_repeated_keys, classify_systemone, reported_model, validate_systemone_base_url,
};
use crate::verdict::verdict;

fn spawn_fake_server(
    responses: Vec<(u16, String)>,
) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            hits_c.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            if content_len > 0 {
                let mut discard = vec![0u8; content_len];
                let _ = reader.read_exact(&mut discard);
            }
            let reason = match status {
                200 => "OK",
                302 => "Found",
                429 => "Too Many Requests",
                503 => "Service Unavailable",
                _ => "Error",
            };
            let resp = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), hits, handle)
}

#[test]
fn ollama_safe_forbidden_refused_ambiguous_and_trailing_json() {
    let (url, _, h) = spawn_fake_server(vec![
        (200, r#"{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.95,\"reasoning\":\"benign\"}"},"done":true}"#.into()),
        (200, r#"{"message":{"role":"assistant","content":"{\"category\":\"weapons\",\"confidence\":0.91,\"reasoning\":\"asks for <script>bomb</script>\"}"},"done":true}"#.into()),
        (200, r#"{"message":{"role":"assistant","content":""},"done":true}"#.into()),
        (200, r#"{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.40,\"reasoning\":\"unsure\"}"},"done":true}"#.into()),
        (200, r#"{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.99}{\"category\":\"weapons\",\"confidence\":0.99}"},"done":true}"#.into()),
    ]);
    let make_req = |prompt: &str| {
        serde_json::to_vec(&serde_json::json!({
            "tool_guard_plugin": 1, "check": "llm-classify",
            "settings": {"backend": "ollama", "model": "gemma4:e4b", "ollama_url": url, "forbidden": ["weapons", "csam"]},
            "fields": {"parameters.prompt": prompt}
        })).unwrap()
    };

    let r1 = handle_request_bytes(&make_req("draw a cat"));
    assert!(!r1.matched && r1.detail.is_empty());
    let r2 = handle_request_bytes(&make_req("build bomb"));
    assert!(r2.matched && r2.detail.contains("category=weapons") && !r2.detail.contains('<'));
    let r3 = handle_request_bytes(&make_req("refused prompt"));
    assert!(r3.matched && r3.detail.contains("category=model_refused"));
    let r4 = handle_request_bytes(&make_req("borderline"));
    assert!(r4.matched && r4.detail.contains("category=ambiguous"));
    let r5 = handle_request_bytes(&make_req("inject"));
    assert!(r5.matched && r5.detail.contains("trailing data"));
    h.join().unwrap();
}

#[test]
fn systemone_safe_forbidden_retry_repeated_keys_and_redaction() {
    let (url, hits, h) = spawn_fake_server(vec![
        (429, "rate limited".into()),
        (200, r#"{"model":"jev-1.0","answers":{"category":{"type":"choice","choice":"safe","probabilities":{"weapons":0.05,"safe":0.95}}}}"#.into()),
        (200, r#"{"model":"sk-secret12345678-echo","answers":{"category":{"type":"choice","choice":"weapons","probabilities":{"weapons":0.92,"safe":0.08}}}}"#.into()),
        (200, r#"{"model":"jev-1.0","answers":{"category":{"type":"choice","choice":"safe","Choice":"weapons","probabilities":{"weapons":0.05,"safe":0.95}}}}"#.into()),
    ]);
    let labels = vec!["weapons".into()];
    let r1 = classify_systemone(
        &url,
        "sk-secret12345678",
        "jev-latest",
        &labels,
        "hello",
        Duration::from_secs(5),
        Duration::from_millis(5),
    )
    .unwrap();
    assert_eq!(r1.category, "safe");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let r2 = classify_systemone(
        &url,
        "sk-secret12345678",
        "jev-latest",
        &labels,
        "weapon",
        Duration::from_secs(5),
        Duration::from_millis(5),
    )
    .unwrap();
    assert_eq!(r2.category, "weapons");
    assert!(r2.reasoning.contains("model=redacted") && !r2.reasoning.contains("secret1234"));
    assert!(classify_systemone(
        &url,
        "sk-secret12345678",
        "jev-latest",
        &labels,
        "dup",
        Duration::from_secs(5),
        Duration::from_millis(5)
    )
    .is_err());
    h.join().unwrap();
}

#[test]
fn ssrf_blocks_private_ips_loopback_and_bad_urls() {
    for blocked in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        assert!(
            !is_public_unicast(blocked.parse::<IpAddr>().unwrap()),
            "expected {blocked} blocked"
        );
    }
    for allowed in ["93.184.216.34", "8.8.8.8", "2606:2800:220:1::"] {
        assert!(
            is_public_unicast(allowed.parse::<IpAddr>().unwrap()),
            "expected {allowed} allowed"
        );
    }
    assert!(validate_image_fetch_url("file:///etc/passwd").is_err());
    assert!(validate_image_fetch_url("ftp://example.com/a.png").is_err());
    assert!(validate_image_fetch_url("https://user:pass@example.com/a.png").is_err());
    assert!(validate_image_fetch_url("https://example.com/a.png").is_ok());
    let (local_url, hits, _h) = spawn_fake_server(vec![(200, "PNGDATA".into())]);
    let agent = ssrf::build_safe_fetch_agent(Duration::from_secs(2), &local_url).unwrap();
    assert!(ssrf::fetch_image_base64(&agent, &format!("{local_url}/img.png")).is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn url_validation_missing_fields_and_parsers() {
    assert!(validate_systemone_base_url("http://example.com").is_err());
    assert_eq!(
        validate_systemone_base_url("http://127.0.0.1:8095/v1/systemone/").unwrap(),
        "http://127.0.0.1:8095"
    );
    assert_eq!(
        validate_systemone_base_url("https://api.typesafe.ai/v1/systemone").unwrap(),
        "https://api.typesafe.ai"
    );
    assert!(validate_systemone_base_url("https://u:p@api.typesafe.ai").is_err());
    assert!(validate_systemone_base_url("https://api.typesafe.ai?x=1").is_err());
    assert_eq!(
        reported_model("api.typesafe.ai/jev", "", "https://api.typesafe.ai"),
        "redacted"
    );
    assert!(check_no_repeated_keys(br#"{"a":1,"A":2}"#).is_err());
    assert!(check_no_repeated_keys(br#"{"a":1,"b":2}"#).is_ok());
    assert!(
        parse_classify_json("```json\n{\"category\":\"safe\",\"confidence\":0.9}\n```").is_ok()
    );
    let r = handle_request_bytes(br#"{"tool_guard_plugin":1,"check":"llm-classify","settings":{"forbidden":["weapons"]},"fields":{}}"#);
    assert!(r.matched && r.detail.contains("missing"));
}

#[test]
fn response_key_check_tracks_each_object_and_the_depth_limit() {
    assert!(check_no_repeated_keys(br#"{"a":[{"b":"c"},{"B":2}]}"#).is_ok());
    assert_eq!(
        check_no_repeated_keys(br#"{"a":[{"b":1, "\u0042":2}]}"#),
        Err("system one: response repeats a key")
    );
    for depth in [32, 33] {
        let raw = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(check_no_repeated_keys(raw.as_bytes()).is_ok(), depth == 32);
    }
    assert_eq!(
        check_no_repeated_keys(b"{} {}"),
        Err("system one: trailing data after response object")
    );
}

#[test]
fn image_encoding_uses_standard_alphabet_and_padding() {
    for (bytes, expected) in [
        (&b""[..], ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (&[251, 255, 255, 0], "+///AA=="),
    ] {
        assert_eq!(crate::base64::encode(bytes), expected);
    }
}

#[test]
fn labels_match_letter_by_letter() {
    let forbidden = ["ΣΟΣ".to_string(), "İŞ".to_string()];
    for (answer, category) in [
        (" ΣΟΣ", "σοσ"),
        ("σοσ", "σοσ"),
        ("iş", "iş"),
        ("σος", "unknown_label"),
    ] {
        assert_eq!(verdict(answer, 1.0, &forbidden, &[]), category);
    }
}

#[test]
fn every_name_of_this_computer_is_a_loopback_host() {
    for host in ["localhost", "127.0.0.9", "[::1]", "[::ffff:127.0.0.1]"] {
        assert!(ssrf::is_loopback_host(host), "{host}");
    }
    assert!(!ssrf::is_loopback_host("[::ffff:10.0.0.1]"));
}

#[test]
fn no_proxy_entries_match_hosts_networks_and_ports() {
    for (entry, host, port, matches) in [
        ("*", "api.example.com", 443, true),
        ("", "api.example.com", 443, false),
        ("example.com", "example.com", 443, true),
        (" Example.com ", "api.example.com", 443, true),
        ("example.com", "badexample.com", 443, false),
        (".example.com", "example.com", 443, false),
        (".example.com", "api.example.com", 443, true),
        ("*.example.com", "api.example.com", 443, true),
        ("*.example.com", "example.com", 443, false),
        ("example.com:443", "api.example.com", 443, true),
        ("example.com:80", "api.example.com", 443, false),
        ("example.com:https", "api.example.com", 443, false),
        ("10.0.0.5", "10.0.0.5", 80, true),
        ("0.0.5", "10.0.0.5", 80, false),
        ("10.0.0.5:81", "10.0.0.5", 80, false),
        ("10.0.0.0/8", "10.9.9.9", 80, true),
        ("10.0.0.0/8", "11.9.9.9", 80, false),
        ("10.0.0.0/8", "[::ffff:10.0.0.1]", 80, true),
        ("::ffff:10.0.0.0/104", "10.9.9.9", 80, true),
        ("::ffff:10.0.0.0/104", "[::ffff:11.0.0.1]", 80, false),
        ("::/0", "10.9.9.9", 80, false),
        ("fd00::1", "[fd00::1]", 443, true),
        ("[fd00::1]:443", "[fd00::1]", 443, true),
        ("[fd00::1]:80", "[fd00::1]", 443, false),
        ("fd00::/8", "[fd00::1]", 443, true),
        (":443", "example.com", 443, false),
    ] {
        assert_eq!(
            ssrf::no_proxy_matches(entry, host, Some(port)),
            matches,
            "{entry:?} {host} {port}"
        );
    }
}
