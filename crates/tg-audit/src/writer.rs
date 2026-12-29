use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::canonical::{
    marshal_record, trace_hash, verify_trace_hash, MAX_TRACE_RECORD_BYTES,
    MAX_TRACE_RECORD_SCAN_BYTES,
};
use crate::error::Error;
use crate::go_json::parse_trace_go_json;
use crate::trace::Trace;
use crate::verify::{needs_record_separator, verify};

const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(5);
const DEFAULT_LOCK_RETRY: Duration = Duration::from_millis(2);
const TORN_HEADS: [&[u8]; 2] = [
    b"{\"_canonical_v\":\"v2\",\"trace_id\":\"trc-",
    b"{\"trace_id\":\"trc-",
];

/// Locks the log and syncs each new record in the chain.
#[derive(Debug, Clone)]
pub struct Writer {
    path: PathBuf,
    lock_wait: Duration,
}

impl Writer {
    /// Creates a Writer for the audit log at `path` using the defaults
    /// (lock file `<log>.lock`, 5 s timeout, mode 0600, fsync on every append).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock_wait: DEFAULT_LOCK_WAIT,
        }
    }

    /// Overrides the maximum time to wait for `<log>.lock`.
    pub fn with_lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    pub fn lock_path(&self) -> PathBuf {
        lock_path_for(&self.path)
    }

    /// Acquires `<log>.lock`, trims an incomplete torn tail record if present,
    /// verifies the chain, appends the JSONL line, and fsyncs (rolling back on error).
    pub fn append(&self, trace: &mut Trace) -> Result<String, Error> {
        let _lock = acquire_exclusive_lock(&self.path, self.lock_wait)?;
        let _ = trim_torn_tail(&self.path)?;
        let (prev_hash, needs_sep) = verify_existing_chain(&self.path)?;

        trace.previous_trace_hash = prev_hash;
        let computed = trace_hash(trace)?;
        trace.trace_hash = computed.clone();

        let line = marshal_record(trace)?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&self.path)?;
        let pre_size = file.metadata()?.len();

        let mut record = Vec::with_capacity(line.len() + 2);
        if needs_sep {
            record.push(b'\n');
        }
        record.extend_from_slice(&line);
        record.push(b'\n');

        if let Err(err) = file.write_all(&record).and_then(|()| file.sync_all()) {
            let _ = rollback_file(&self.path, &file, pre_size);
            return Err(Error::Io(err));
        }
        Ok(computed)
    }
}

fn rollback_file(path: &Path, file: &File, size: u64) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        let _ = path;
        file.set_len(size)?;
        file.sync_all()
    }
    #[cfg(windows)]
    {
        let _ = file;
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(size)?;
        f.sync_all()
    }
}

fn is_torn_record(raw: &[u8]) -> bool {
    let mut row = raw;
    while row.last() == Some(&0) {
        row = &row[..row.len() - 1];
    }
    if row.len() > MAX_TRACE_RECORD_BYTES
        || !TORN_HEADS
            .iter()
            .any(|h| row[..row.len().min(h.len())] == h[..row.len().min(h.len())])
    {
        return false;
    }
    let complete = matches!(
        serde_json::Deserializer::from_slice(row)
            .into_iter::<serde::de::IgnoredAny>()
            .next(),
        Some(Ok(_))
    );
    !complete && parse_trace_go_json(row).is_err()
}

fn read_tail_chunk(file: &mut File, end: u64) -> io::Result<(u64, Vec<u8>)> {
    let n = end.min((MAX_TRACE_RECORD_SCAN_BYTES + 4) as u64) as usize;
    file.seek(SeekFrom::Start(end - n as u64))?;
    let mut buf = vec![0u8; n];
    file.read_exact(&mut buf)?;
    Ok((end - n as u64, buf))
}

/// Removes one unfinished trailing audit record (matching `engine/src/log.c`)
/// when it has no trailing LF, begins like a trace record, is not a complete
/// JSON object, and sits alone or behind a valid record.
pub fn trim_torn_tail(path: &Path) -> Result<bool, Error> {
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(Error::Io(e)),
    };
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(false);
    }
    let (base, buf) = read_tail_chunk(&mut file, len)?;
    if buf.last() == Some(&b'\n') {
        return Ok(false);
    }
    let rel = buf.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
    if (rel == 0 && base > 0) || !is_torn_record(&buf[rel..]) {
        return Ok(false);
    }
    let cut = base + rel as u64;
    if cut > 0 {
        let (pbase, pbuf) = read_tail_chunk(&mut file, cut)?;
        let pend = pbuf
            .iter()
            .rposition(|b| !matches!(b, b'\n' | b'\r'))
            .map_or(0, |p| p + 1);
        if pend > 0 {
            let pstart = pbuf[..pend]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |p| p + 1);
            if (pstart == 0 && pbase > 0)
                || !parse_trace_go_json(&pbuf[pstart..pend])
                    .and_then(|t| verify_trace_hash(&t))
                    .unwrap_or(false)
            {
                return Ok(false);
            }
        }
    }
    file.set_len(cut)?;
    file.sync_all()?;
    Ok(true)
}

/// Returns the absolute path without links. Unlike canonicalize, allow a missing target or missing parent directories.
pub fn real_path(path: &Path) -> io::Result<PathBuf> {
    use std::path::Component;
    fn resolve(pending: &Path, links: u8) -> io::Result<PathBuf> {
        let mut real = PathBuf::new();
        let mut parts = pending.components();
        while let Some(part) = parts.next() {
            match part {
                Component::ParentDir => {
                    real.pop();
                }
                Component::Normal(name) => {
                    real.push(name);
                    // As in the engine, a part that is missing or closed counts as written.
                    if let Ok(target) = fs::read_link(&real) {
                        if links >= 40 {
                            return Err(io::Error::other("too many links in a path"));
                        }
                        real.pop();
                        real.push(target);
                        real.extend(parts);
                        return resolve(&real, links + 1);
                    }
                }
                _ => real.push(part),
            }
        }
        Ok(real)
    }
    resolve(&std::path::absolute(path)?, 0)
}

/// Returns the path that `path` really leads to. Resolve once before opening or compiling, so all writers lock the same file.
pub fn resolve_log_path(path: &Path, protect: Option<&mut Vec<String>>) -> io::Result<String> {
    if path.as_os_str().is_empty() {
        return Ok(String::new());
    }
    let original = std::path::absolute(path)?;
    let real = real_path(&original)?
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::other("audit path is not UTF-8"))?;
    if let Some(paths) = protect {
        for log in [original.to_string_lossy().as_ref(), &real] {
            paths.extend([log.to_owned(), format!("{log}.lock")]);
        }
    }
    Ok(real)
}

/// Returns the lock file path `<log>.lock` for `log_path`.
fn lock_path_for(log_path: &Path) -> PathBuf {
    let mut os: OsString = log_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Exclusive lock guard held on `<log>.lock` until dropped.
pub struct AuditLock {
    file: File,
}

impl Drop for AuditLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Acquires an exclusive advisory lock on `<log>.lock` (mode 0600 on Unix),
/// waiting up to `wait` before returning `Error::LockTimeout`.
pub fn acquire_exclusive_lock(log_path: &Path, wait: Duration) -> Result<AuditLock, Error> {
    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new(".") {
            fs::create_dir_all(parent)?;
        }
    }
    let lock_path = lock_path_for(log_path);
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    let deadline = Instant::now() + wait;

    loop {
        match file.try_lock() {
            Ok(()) => return Ok(AuditLock { file }),
            Err(fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(Error::LockTimeout {
                        path: lock_path.display().to_string(),
                        wait_ms: wait.as_millis() as u64,
                    });
                }
                thread::sleep(DEFAULT_LOCK_RETRY);
            }
            Err(fs::TryLockError::Error(e)) if e.kind() == io::ErrorKind::Interrupted => {
                continue;
            }
            Err(fs::TryLockError::Error(e)) => return Err(Error::Io(e)),
        }
    }
}

fn verify_existing_chain(path: &Path) -> Result<(String, bool), Error> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((String::new(), false)),
        Err(e) => return Err(Error::Io(e)),
    };

    let needs_sep = needs_record_separator(&mut file)?;
    let report = verify(BufReader::with_capacity(1 << 20, file));
    if !report.intact {
        return Err(Error::BrokenChain {
            line: report.first_failure_at,
            reason: report.failure_reason,
        });
    }
    Ok((report.tail_hash, needs_sep))
}
