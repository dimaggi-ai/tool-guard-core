//! Minimal blocking HTTP/1.1 keep-alive server built on `httparse` and `std::net`.
//! Blocking `accept`, instant idle keep-alive shutdown, RFC 9112 framing checks,
//! total header/body deadlines, single write per response/log line, connection cap.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_BODY_BYTES: usize = 1 << 20;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Lines of a header block or of the trailer behind a chunked body.
const MAX_HEADERS: usize = 256;
pub const MAX_CONNS: usize = 2048;
pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_too_large: bool,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn query_param(&self, key: &str) -> Option<String> {
        self.query
            .split('&')
            .filter(|p| !p.is_empty())
            .find_map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (k == key).then(|| percent_decode(v, true))
            })
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json_value<T: serde::Serialize>(status: u16, value: &T) -> Self {
        let mut body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        body.push(b'\n');
        Self {
            status,
            content_type: "application/json",
            extra_headers: Vec::new(),
            body,
        }
    }

    pub fn err_json(status: u16, msg: impl AsRef<str>) -> Self {
        Self::json_value(status, &serde_json::json!({"error": msg.as_ref()}))
    }

    pub fn text(status: u16, text: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            extra_headers: Vec::new(),
            body: text.into().into_bytes(),
        }
    }

    pub fn http_error(status: u16, msg: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![("X-Content-Type-Options", "nosniff".to_string())],
            body: format!("{msg}\n").into_bytes(),
        }
    }

    pub fn with_header(mut self, k: &'static str, v: impl Into<String>) -> Self {
        self.extra_headers.push((k, v.into()));
        self
    }
}

struct ConnSlot {
    #[cfg_attr(not(unix), allow(dead_code))]
    stream: TcpStream,
    in_flight: AtomicBool,
}

/// Coordinates graceful shutdown: unblocks `accept()` and closes idle connections immediately.
pub struct ServerControl {
    shutdown: AtomicBool,
    wake_addr: Mutex<Option<SocketAddr>>,
    conns: Mutex<HashMap<u64, Arc<ConnSlot>>>,
    next_id: AtomicU64,
    active_count: AtomicUsize,
}

impl ServerControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            shutdown: AtomicBool::new(false),
            wake_addr: Mutex::new(None),
            conns: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
        })
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn trigger_shutdown(&self) {
        if self.shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(addr) = *self.wake_addr.lock().unwrap_or_else(|e| e.into_inner()) {
            let target = if addr.ip().is_unspecified() {
                if addr.is_ipv6() {
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], addr.port()))
                } else {
                    SocketAddr::from(([127, 0, 0, 1], addr.port()))
                }
            } else {
                addr
            };
            let _ = TcpStream::connect_timeout(&target, Duration::from_millis(200));
        }
        for slot in self
            .conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            if !slot.in_flight.load(Ordering::SeqCst) {
                let _ = slot.stream.shutdown(Shutdown::Both);
            }
        }
    }

    fn register(&self, stream: &TcpStream) -> Option<(u64, Arc<ConnSlot>)> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(ConnSlot {
            stream: stream.try_clone().ok()?,
            in_flight: AtomicBool::new(false),
        });
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&slot));
        Some((id, slot))
    }

    fn unregister(&self, id: u64) {
        self.conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
}

pub fn serve<F>(listener: TcpListener, ctrl: Arc<ServerControl>, handler: Arc<F>) -> io::Result<()>
where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    serve_with_limits(listener, ctrl, handler, MAX_CONNS, READ_HEADER_TIMEOUT)
}

pub fn serve_with_limits<F>(
    listener: TcpListener,
    ctrl: Arc<ServerControl>,
    handler: Arc<F>,
    max_conns: usize,
    header_timeout: Duration,
) -> io::Result<()>
where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    if let Ok(local) = listener.local_addr() {
        *ctrl.wake_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(local);
    }
    listener.set_nonblocking(false)?;

    let mut last_accept_err: Option<Instant> = None;
    while !ctrl.is_shutdown() {
        match listener.accept() {
            Ok((stream, _))
                if ctrl.is_shutdown() || ctrl.active_count.load(Ordering::Relaxed) >= max_conns =>
            {
                drop(stream);
            }
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                ctrl.active_count.fetch_add(1, Ordering::Relaxed);
                let (h, c) = (Arc::clone(&handler), Arc::clone(&ctrl));
                let work = move || {
                    let _ = catch_unwind(AssertUnwindSafe(|| {
                        handle_connection(stream, &c, h.as_ref(), header_timeout);
                    }));
                    c.active_count.fetch_sub(1, Ordering::Relaxed);
                };
                // Without a free thread only this connection is closed. The next one may work.
                if let Err(e) = thread::Builder::new().spawn(work) {
                    ctrl.active_count.fetch_sub(1, Ordering::Relaxed);
                    let _ = writeln!(io::stderr(), "tg-proxy: no thread for a connection: {e}");
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if !ctrl.is_shutdown() => {
                let now = Instant::now();
                if last_accept_err.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1)) {
                    let _ =
                        io::stderr().write_all(format!("tg-proxy: accept error: {e}\n").as_bytes());
                    last_accept_err = Some(now);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while ctrl.active_count.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn handle_connection<F: Fn(&Request) -> Response>(
    stream: TcpStream,
    ctrl: &ServerControl,
    handler: &F,
    header_timeout: Duration,
) {
    let Some((id, slot)) = ctrl.register(&stream) else {
        return;
    };
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let mut input = Input {
        stream,
        buf: Vec::with_capacity(8192),
        tmp: [0; 8192],
    };
    let mut first_req = true;

    let reject = |input: &mut Input, status: u16, msg: &str, linger: bool| {
        let _ = write_response(&mut input.stream, &Response::http_error(status, msg), false);
        if linger {
            lingering_close(&mut input.stream, &mut input.tmp);
        }
    };

    while !ctrl.is_shutdown() {
        slot.in_flight.store(false, Ordering::SeqCst);
        if ctrl.is_shutdown() {
            break;
        }
        let header_end = match input.headers(header_timeout, first_req) {
            Ok(pos) => pos,
            Err(ReadError::TooLarge) => {
                reject(&mut input, 431, "Request Header Fields Too Large", true);
                break;
            }
            Err(ReadError::Invalid) => {
                reject(&mut input, 400, "Bad Request", false);
                break;
            }
            Err(ReadError::Io) => break,
        };
        first_req = false;
        slot.in_flight.store(true, Ordering::SeqCst);
        let req_start = Instant::now();
        let body_deadline = req_start + READ_TIMEOUT;

        let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Request::new(&mut raw_headers);
        match parsed.parse(&input.buf[..header_end]) {
            Ok(s) if s.is_complete() => {}
            Err(httparse::Error::TooManyHeaders) => {
                reject(&mut input, 431, "Request Header Fields Too Large", true);
                break;
            }
            _ => {
                reject(&mut input, 400, "Bad Request", false);
                break;
            }
        }

        let method = parsed.method.unwrap_or("").to_string();
        let target = parsed.path.unwrap_or("/");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        // Absolute-form request targets use the same literal path as origin-form.
        let path = match path.split_once("://") {
            Some((scheme, rest))
                if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") =>
            {
                rest.find('/')
                    .filter(|&i| i > 0)
                    .map_or(path, |i| &rest[i..])
            }
            _ => path,
        };
        let (path, query) = (path.to_owned(), query.to_owned());

        let mut headers = Vec::with_capacity(parsed.headers.len());
        let http11 = parsed.version == Some(1);
        let (mut content_length, mut is_chunked, mut host_seen) = (None, false, false);
        let (mut conn_close, mut expect_continue, mut bad_expect, mut bad_framing) =
            (!http11, false, false, false);

        for h in parsed.headers.iter() {
            let val = String::from_utf8_lossy(h.value).trim().to_string();
            if h.name.eq_ignore_ascii_case("host") {
                bad_framing |= host_seen;
                host_seen = true;
            } else if h.name.eq_ignore_ascii_case("content-length") {
                // httparse already strips surrounding spaces and tabs.
                match val.parse::<usize>() {
                    Ok(n)
                        if h.value.iter().all(u8::is_ascii_digit)
                            && content_length.is_none_or(|prev| prev == n) =>
                    {
                        content_length = Some(n)
                    }
                    _ => bad_framing = true,
                }
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                bad_framing |= is_chunked || !http11 || !h.value.eq_ignore_ascii_case(b"chunked");
                is_chunked = true;
            } else if h.name.eq_ignore_ascii_case("connection") {
                let low = val.to_ascii_lowercase();
                if low.contains("close") {
                    conn_close = true;
                } else if low.contains("keep-alive") {
                    conn_close = false;
                }
            } else if h.name.eq_ignore_ascii_case("expect") {
                if val.eq_ignore_ascii_case("100-continue") {
                    expect_continue = true;
                } else {
                    bad_expect = true;
                }
            }
            headers.push((h.name.to_string(), val));
        }

        if bad_framing || (http11 && !host_seen) || (is_chunked && content_length.is_some()) {
            reject(&mut input, 400, "Bad Request", false);
            break;
        }
        if bad_expect {
            reject(&mut input, 417, "Expectation Failed", false);
            break;
        }
        input.buf.drain(..header_end);

        if expect_continue
            && content_length.is_none_or(|cl| cl <= MAX_BODY_BYTES)
            && input
                .stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .is_err()
        {
            break;
        }

        let body = if is_chunked {
            input.chunked(body_deadline)
        } else {
            input.fixed(content_length.unwrap_or(0), body_deadline)
        };
        let (body, body_too_large) = match body {
            Ok(body) => (body, false),
            Err(ReadError::TooLarge) => {
                conn_close = true;
                (Vec::new(), true)
            }
            Err(ReadError::Invalid) => {
                reject(&mut input, 400, "invalid chunked encoding", false);
                break;
            }
            Err(ReadError::Io) => break,
        };
        let req = Request {
            method,
            path,
            query,
            headers,
            body,
            body_too_large,
        };
        let resp = match catch_unwind(AssertUnwindSafe(|| handler(&req))) {
            Ok(r) => r,
            Err(payload) => {
                let msg = panic_message(payload);
                let _ = io::stderr().write_all(
                    format!(
                        "tg-proxy: handler panic on {} {}: {msg}\n",
                        req.method, req.path
                    )
                    .as_bytes(),
                );
                Response::json_value(
                    500,
                    &serde_json::json!({
                        "decision": "denied",
                        "action_taken": "denied",
                        "decision_reason": format!("policy evaluator error; failing closed (unconditional \u{2014} see safeEvaluate): engine panic: {msg}")
                    }),
                )
            }
        };

        let keep_alive = !conn_close && !ctrl.is_shutdown();
        let ok = write_response(&mut input.stream, &resp, keep_alive).is_ok();
        let line = format!(
            "tg-proxy: {} {} -> {} in {:?}\n",
            req.method,
            req.path,
            resp.status,
            req_start.elapsed()
        );
        let _ = io::stderr().write_all(line.as_bytes());
        if !ok || !keep_alive {
            if body_too_large {
                lingering_close(&mut input.stream, &mut input.tmp);
            }
            break;
        }
    }
    ctrl.unregister(id);
}

/// RFC 9112 section 9.6 lingering close so clients still transmitting an
/// oversized request receive 413/431 instead of TCP RST. Half a second at most.
fn lingering_close(stream: &mut TcpStream, tmp: &mut [u8]) {
    let _ = stream.shutdown(Shutdown::Write);
    let end = Instant::now() + Duration::from_millis(500);
    let mut drained = 0usize;
    while drained < 3 * 1024 * 1024 {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

enum ReadError {
    TooLarge,
    Invalid,
    Io,
}

// Keep bytes beyond the current message for the next request.
struct Input {
    stream: TcpStream,
    buf: Vec<u8>,
    tmp: [u8; 8192],
}

impl Input {
    fn read_more(&mut self, deadline: Option<Instant>) -> Result<(), ReadError> {
        let timeout = deadline.map_or(IDLE_TIMEOUT, |end| {
            end.saturating_duration_since(Instant::now())
        });
        if timeout.is_zero() {
            return Err(ReadError::Io);
        }
        let _ = self.stream.set_read_timeout(Some(timeout));
        loop {
            match self.stream.read(&mut self.tmp) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) | Ok(0) => return Err(ReadError::Io),
                Ok(n) => {
                    self.buf.extend_from_slice(&self.tmp[..n]);
                    return Ok(());
                }
            }
        }
    }

    fn headers(&mut self, timeout: Duration, first_req: bool) -> Result<usize, ReadError> {
        let mut deadline = (first_req || !self.buf.is_empty()).then(|| Instant::now() + timeout);
        let mut start = 0;
        // Some clients send one empty line after a body (RFC 9112 section 2.2).
        let mut blank_allowed = !first_req;
        loop {
            if blank_allowed && self.buf.starts_with(b"\r\n") {
                self.buf.drain(..2);
                blank_allowed = false;
            }
            while let Some(n) = self.buf[start..].iter().position(|&b| b == b'\n') {
                if n == 0 || self.buf[start + n - 1] != b'\r' {
                    return Err(ReadError::Invalid);
                }
                if n == 1 {
                    return if start == 0 {
                        Err(ReadError::Invalid)
                    } else if start + 2 > MAX_HEADER_BYTES {
                        Err(ReadError::TooLarge)
                    } else {
                        Ok(start + 2)
                    };
                }
                start += n + 1;
            }
            if self.buf.len() > MAX_HEADER_BYTES {
                return Err(ReadError::TooLarge);
            }
            self.read_more(deadline)?;
            deadline.get_or_insert_with(|| Instant::now() + timeout);
        }
    }

    fn fill(&mut self, length: usize, deadline: Instant) -> Result<(), ReadError> {
        while self.buf.len() < length {
            self.read_more(Some(deadline))?;
        }
        Ok(())
    }

    fn fixed(&mut self, length: usize, deadline: Instant) -> Result<Vec<u8>, ReadError> {
        if length > MAX_BODY_BYTES {
            return Err(ReadError::TooLarge);
        }
        self.fill(length, deadline)?;
        Ok(self.buf.drain(..length).collect())
    }

    fn line_end(&mut self, deadline: Instant) -> Result<usize, ReadError> {
        loop {
            if let Some(lf) = self.buf.iter().position(|&b| b == b'\n') {
                return lf
                    .checked_sub(1)
                    .filter(|&pos| self.buf[pos] == b'\r')
                    .ok_or(ReadError::Invalid);
            }
            if self.buf.len() > 8192 {
                return Err(ReadError::Invalid);
            }
            self.read_more(Some(deadline))?;
        }
    }

    fn chunked(&mut self, deadline: Instant) -> Result<Vec<u8>, ReadError> {
        let mut out = Vec::new();
        loop {
            let end = self.line_end(deadline)?;
            let line = String::from_utf8_lossy(&self.buf[..end]);
            let hex = line.split_once(';').map_or(line.as_ref(), |(hex, _)| hex);
            if !(1..=16).contains(&hex.len()) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ReadError::Invalid);
            }
            let len = usize::from_str_radix(hex, 16).map_err(|_| ReadError::Invalid)?;
            self.buf.drain(..end + 2);
            if len == 0 {
                for _ in 0..=MAX_HEADERS {
                    let end = self.line_end(deadline)?;
                    self.buf.drain(..end + 2);
                    if end == 0 {
                        return Ok(out);
                    }
                }
                return Err(ReadError::Invalid);
            }
            if len > MAX_BODY_BYTES - out.len() {
                return Err(ReadError::TooLarge);
            }
            self.fill(len + 2, deadline)?;
            if &self.buf[len..len + 2] != b"\r\n" {
                return Err(ReadError::Invalid);
            }
            out.extend_from_slice(&self.buf[..len]);
            self.buf.drain(..len + 2);
        }
    }
}

fn write_response(stream: &mut TcpStream, resp: &Response, keep_alive: bool) -> io::Result<()> {
    let reason = match resp.status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut out = Vec::with_capacity(192 + resp.body.len());
    let _ =
        write!(
        out,
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {conn}\r\n",
        resp.status, resp.content_type, resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        let _ = write!(out, "{k}: {v}\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&resp.body);
    stream.write_all(&out)
}

pub fn percent_encode_path_segment(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xf) as usize] as char);
        }
    }
    out
}

pub fn percent_decode_path(s: &str) -> String {
    percent_decode(s, false)
}

fn percent_decode(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some((&byte, tail)) = rest.split_first() {
        if let [b'%', hi, lo, next @ ..] = rest {
            if let (Some(h), Some(l)) = ((*hi as char).to_digit(16), (*lo as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                rest = next;
                continue;
            }
        }
        out.push(if plus_as_space && byte == b'+' {
            b' '
        } else {
            byte
        });
        rest = tail;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".to_string())
}
