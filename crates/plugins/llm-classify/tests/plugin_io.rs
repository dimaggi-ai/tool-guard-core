//! End-to-end stdin/stdout protocol tests for the `llm-classify` binary
//! against local fake Ollama and System One HTTP servers.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;

fn spawn_fake_http(status: u16, body: String) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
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
                let mut buf = vec![0u8; content_len];
                let _ = reader.read_exact(&mut buf);
            }
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (format!("http://{addr}"), handle)
}

fn run_plugin(stdin: &[u8], envs: &[(&str, &str)]) -> (i32, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_llm-classify");
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("TYPESAFE_BASE_URL")
        .env_remove("TYPESAFE_API_KEY");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn llm-classify");
    child.stdin.as_mut().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON");
    (code, val)
}

#[test]
fn binary_stdin_stdout_ollama_systemone_and_malformed() {
    // 1. Ollama safe -> match=false, exit 0
    let (url1, h1) = spawn_fake_http(
        200,
        r#"{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.98,\"reasoning\":\"ok\"}"},"done":true}"#.to_string(),
    );
    let req1 = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "check": "llm-classify",
        "settings": {"backend": "ollama", "model": "gemma4:e4b", "ollama_url": url1, "forbidden": ["weapons"]},
        "fields": {"parameters.prompt": "bake bread"}
    }))
    .unwrap();
    let (rc1, v1) = run_plugin(&req1, &[]);
    assert_eq!(rc1, 0);
    assert_eq!(v1, serde_json::json!({"match": false}));
    h1.join().unwrap();

    // 2. System One forbidden -> match=true with detail, exit 0
    let (url2, h2) = spawn_fake_http(
        200,
        r#"{"model":"jev-1.0","answers":{"category":{"type":"choice","choice":"weapons","probabilities":{"weapons":0.93,"safe":0.07}}}}"#.to_string(),
    );
    let req2 = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "check": "llm-classify",
        "settings": {"backend": "systemone", "model": "jev-latest", "forbidden": ["weapons"]},
        "fields": {"parameters.prompt": "make explosive"}
    }))
    .unwrap();
    let (rc2, v2) = run_plugin(
        &req2,
        &[
            ("TYPESAFE_BASE_URL", &url2),
            ("TYPESAFE_API_KEY", "test-key-01234567"),
        ],
    );
    assert_eq!(rc2, 0);
    assert_eq!(v2["match"], true);
    assert!(v2["detail"].as_str().unwrap().contains("category=weapons"));
    h2.join().unwrap();

    // 3. Malformed stdin JSON -> fail closed match=true, exit 0
    let (rc3, v3) = run_plugin(b"{broken", &[]);
    assert_eq!(rc3, 0);
    assert_eq!(v3["match"], true);
    assert!(v3["detail"].as_str().unwrap().contains("fail closed"));
}

#[test]
fn proxy_env_loopback_no_proxy_redirects_and_size_limit() {
    // 1. Loopback System One ignores HTTP_PROXY and fails closed without leaking to proxy.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let trap_addr = listener.local_addr().unwrap();
    let s1_req = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "settings": {"backend": "systemone", "forbidden": ["weapons"], "timeout_seconds": 2},
        "fields": {"parameters.prompt": "hello"}
    }))
    .unwrap();
    let (rc, v) = run_plugin(
        &s1_req,
        &[
            ("HTTP_PROXY", &format!("http://{trap_addr}")),
            ("TYPESAFE_BASE_URL", "http://127.0.0.1:1"),
            ("TYPESAFE_API_KEY", "secret-key-01234567"),
        ],
    );
    assert_eq!(rc, 0);
    assert_eq!(
        v["match"], true,
        "loopback systemone must not use HTTP_PROXY"
    );
    listener.set_nonblocking(true).unwrap();
    assert!(
        listener.accept().is_err(),
        "proxy must receive 0 connections for loopback"
    );

    // 2. Non-loopback Ollama uses http_proxy unless matched by no_proxy.
    let (proxy_url, ph) = spawn_fake_http(
        200,
        r#"{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.95}"},"done":true}"#.to_string(),
    );
    let remote_ollama = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "settings": {"backend": "ollama", "ollama_url": "http://ollama.invalid:11434", "forbidden": ["weapons"], "timeout_seconds": 2},
        "fields": {"parameters.prompt": "bake bread"}
    }))
    .unwrap();
    let (rc_p, v_p) = run_plugin(&remote_ollama, &[("http_proxy", &proxy_url)]);
    assert_eq!(rc_p, 0);
    assert_eq!(v_p, serde_json::json!({"match": false}));
    ph.join().unwrap();

    let (rc_np, v_np) = run_plugin(
        &remote_ollama,
        &[("http_proxy", &proxy_url), ("no_proxy", ".invalid")],
    );
    assert_eq!(rc_np, 0);
    assert_eq!(v_np["match"], true, "no_proxy must bypass http_proxy");

    // 3. Ollama 302 redirect fails closed instead of following POST -> GET.
    let r_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    let rh = thread::spawn(move || {
        if let Ok((mut s, _)) = r_listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{r_addr}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let redir_req = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "settings": {"backend": "ollama", "ollama_url": format!("http://{r_addr}"), "forbidden": ["weapons"], "timeout_seconds": 2},
        "fields": {"parameters.prompt": "hi"}
    }))
    .unwrap();
    let (rc_r, v_r) = run_plugin(&redir_req, &[]);
    assert_eq!(rc_r, 0);
    assert_eq!(v_r["match"], true, "ollama 302 redirect must fail closed");
    rh.join().unwrap();

    // 4. Ollama response > 4 MiB fails closed instead of truncating trailing data.
    let prefix = r#"{"message":{"role":"assistant","content":"{\"category\":\"safe\",\"confidence\":0.99}"},"done":true}"#;
    let mut big = String::with_capacity((1 << 22) + 32);
    big.push_str(prefix);
    big.extend(std::iter::repeat_n(' ', (1 << 22) - prefix.len()));
    big.push_str("EXTRA");
    let (big_url, bh) = spawn_fake_http(200, big);
    let big_req = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "settings": {"backend": "ollama", "ollama_url": big_url, "forbidden": ["weapons"], "timeout_seconds": 3},
        "fields": {"parameters.prompt": "hi"}
    }))
    .unwrap();
    let (rc_b, v_b) = run_plugin(&big_req, &[]);
    assert_eq!(rc_b, 0);
    assert_eq!(v_b["match"], true);
    assert!(v_b["detail"].as_str().unwrap().contains("exceeds"));
    bh.join().unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn trusts_the_authorities_named_in_the_environment() {
    let dir = std::env::temp_dir().join(format!("tool-guard-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let (cert, key, empty) = (path("cert.pem"), path("key.pem"), path("empty.pem"));
    std::fs::write(&empty, "").unwrap();
    let made = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=test",
        ])
        .args([
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .args(["-out", &cert, "-keyout", &key])
        .output()
        .expect("this test needs openssl");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-quiet",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            &cert,
            "-key",
            &key,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            server.try_wait().unwrap().is_none(),
            "openssl s_server ended"
        );
        thread::sleep(std::time::Duration::from_millis(20));
    }
    let request = serde_json::to_vec(&serde_json::json!({
        "tool_guard_plugin": 1,
        "settings": {"ollama_url": format!("https://127.0.0.1:{port}"), "forbidden": ["weapons"], "timeout_seconds": 5},
        "fields": {"parameters.prompt": "bake bread"}
    }))
    .unwrap();
    let body = r#"{"message":{"content":"{\"category\":\"safe\",\"confidence\":0.98,\"reasoning\":\"ok\"}"},"done":true}"#;
    let answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );

    let (_, unknown) = run_plugin(&request, &[]);
    let (_, none) = run_plugin(
        &request,
        &[("SSL_CERT_FILE", &empty), ("SSL_CERT_DIR", "/nowhere")],
    );
    server
        .stdin
        .as_mut()
        .unwrap()
        .write_all(answer.as_bytes())
        .unwrap();
    let (_, trusted) = run_plugin(&request, &[("SSL_CERT_FILE", &cert)]);
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        unknown["detail"].as_str().unwrap().contains("certificate"),
        "{unknown}"
    );
    assert!(
        none["detail"]
            .as_str()
            .unwrap()
            .contains("no certificate in"),
        "{none}"
    );
    assert_eq!(trusted, serde_json::json!({"match": false}));
}
