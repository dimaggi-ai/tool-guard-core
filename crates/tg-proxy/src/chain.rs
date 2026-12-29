//! SHA-256 hash-chained JSONL audit log with startup full-chain verification,
//! size-based pre-rotation, three fsync modes, durable rollback, and sticky poisoning.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use tg_audit::verify::{
    needs_record_separator, read_scan_line, rotation_set_oldest_first, verify_file, LineRead,
};
use tg_audit::{
    acquire_exclusive_lock, marshal_record, parse_trace_go_json, trace_hash, trim_torn_tail,
    AuditLock, Trace, CANONICAL_TRACE_VERSION, MAX_TRACE_RECORD_BYTES,
};

use crate::config::AuditSyncMode;

/// Structured audit error distinguishing recoverable rollbacks from sticky poisoning
/// and indeterminate durability transitions.
#[derive(Debug, Clone)]
pub struct AuditError {
    msg: String,
    pub poisoned: bool,
    pub indeterminate: bool,
}

impl AuditError {
    pub fn plain(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            poisoned: false,
            indeterminate: false,
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

/// Minimal file surface used by append/rollback/rotation so fault-injection tests
/// can exercise short writes, sync errors, and rollback failures deterministically.
pub trait AuditLogFile: Send {
    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize>;
    fn sync_all(&mut self) -> io::Result<()>;
    fn size(&self) -> io::Result<u64>;
    fn truncate(&mut self, size: u64) -> io::Result<()>;
    fn close(&mut self) -> io::Result<()>;
}

pub struct DiskAuditLog {
    file: Option<File>,
    #[cfg(windows)]
    path: PathBuf,
}

impl DiskAuditLog {
    pub fn open(path: &Path) -> io::Result<Self> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Some(f),
            #[cfg(windows)]
            path: path.to_path_buf(),
        })
    }

    fn file_ref(&self) -> io::Result<&File> {
        self.file
            .as_ref()
            .ok_or_else(|| io::Error::other("audit file is closed"))
    }
}

impl AuditLogFile for DiskAuditLog {
    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file_ref()?.write(buf)
    }
    fn sync_all(&mut self) -> io::Result<()> {
        self.file_ref()?.sync_all()
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.file_ref()?.metadata()?.len())
    }

    #[cfg(not(windows))]
    fn truncate(&mut self, size: u64) -> io::Result<()> {
        self.file_ref()?.set_len(size)
    }

    #[cfg(windows)]
    fn truncate(&mut self, size: u64) -> io::Result<()> {
        let rollback = OpenOptions::new().write(true).open(&self.path)?;
        rollback.set_len(size)?;
        rollback.sync_all()
    }

    fn close(&mut self) -> io::Result<()> {
        self.file.take();
        Ok(())
    }
}

pub type RenameFn = Box<dyn Fn(&Path, &Path) -> io::Result<()> + Send>;
pub type SyncDirFn = Box<dyn Fn(&Path) -> io::Result<()> + Send>;

pub struct RotationOps {
    pub rename: RenameFn,
    pub sync_dir: SyncDirFn,
}

impl Default for RotationOps {
    fn default() -> Self {
        Self {
            rename: Box::new(|from, to| fs::rename(from, to)),
            sync_dir: Box::new(sync_audit_directory),
        }
    }
}

#[cfg(not(windows))]
pub fn sync_audit_directory(dir: &Path) -> io::Result<()> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let d = File::open(target)?;
    d.sync_all()
}

#[cfg(windows)]
pub fn sync_audit_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}

pub struct AuditChain {
    path: PathBuf,
    sync_mode: AuditSyncMode,
    sync_every: u64,
    rotate_bytes: u64,
    /// Held exclusively for the proxy's entire lifetime (across tail recovery,
    /// appends, and rotation) so no second writer can fork the hash chain.
    _lock: AuditLock,
    state: Mutex<ChainState>,
}

struct ChainState {
    file: Box<dyn AuditLogFile>,
    rotation: RotationOps,
    last_hash: String,
    poison_reason: Option<String>,
    needs_separator: bool,
    current_bytes: u64,
    append_seq: u64,
}

impl AuditChain {
    pub fn open(
        path: &Path,
        sync_mode: AuditSyncMode,
        sync_every: u64,
        rotate_bytes: u64,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && parent != Path::new(".") {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("open audit log {:?}: {e}", path))?;
            }
        }

        // Acquire the exclusive lock BEFORE reading/verifying the tail,
        // and keep it for the lifetime of the proxy (including across rotations).
        let lock =
            acquire_exclusive_lock(path, Duration::from_millis(200)).map_err(|e| match e {
                tg_audit::Error::LockTimeout { .. } => {
                    format!("open audit log {path:?}: audit log is locked by another process ({e})")
                }
                e => format!("open audit log {path:?}: cannot lock it: {e}"),
            })?;

        let mut last_hash = String::new();
        let mut needs_separator = false;

        if trim_torn_tail(path).map_err(|e| format!("recover audit log {path:?}: {e}"))? {
            eprintln!("tg-proxy: removed incomplete trailing audit record from {path:?}");
        }

        if let Some((last, needs_sep)) = recover_audit_tail(path)? {
            let want =
                trace_hash(&last).map_err(|e| format!("verify audit tail: canonical hash: {e}"))?;
            if last.trace_hash != want {
                return Err(format!(
                    "audit-log tail integrity check failed: trace {:?} stored hash {:?} does not match canonical recomputation {:?} - refusing to start (run `tg verify -file {}` to locate the tampered record)",
                    last.trace_id, last.trace_hash, want, path.display()
                ));
            }
            verify_full_audit_chain(path)?;
            last_hash = last.trace_hash;
            needs_separator = needs_sep;
        }

        let disk =
            DiskAuditLog::open(path).map_err(|e| format!("open audit log {:?}: {e}", path))?;
        let current_bytes = disk.size().unwrap_or(0);

        Ok(Self {
            path: path.to_path_buf(),
            sync_mode,
            sync_every: sync_every.max(1),
            rotate_bytes,
            _lock: lock,
            state: Mutex::new(ChainState {
                file: Box::new(disk),
                rotation: RotationOps::default(),
                last_hash,
                poison_reason: None,
                needs_separator,
                current_bytes,
                append_seq: 0,
            }),
        })
    }

    /// Replaces the underlying file handle and/or rotation ops (used by fault-injection tests).
    #[cfg(test)]
    pub fn set_test_hooks(
        &self,
        file: Option<Box<dyn AuditLogFile>>,
        rotation: Option<RotationOps>,
    ) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = file {
            g.file = f;
        }
        if let Some(r) = rotation {
            g.rotation = r;
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .poison_reason
            .is_some()
    }

    pub fn last_hash_short(&self) -> String {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        short_hash(&g.last_hash)
    }

    pub fn stats(&self) -> (u64, u64) {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (g.current_bytes, g.append_seq)
    }

    pub fn append(&self, trace: &mut Trace, force_durable: bool) -> Result<(), AuditError> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(reason) = &g.poison_reason {
            return Err(AuditError {
                msg: reason.clone(),
                poisoned: true,
                indeterminate: false,
            });
        }

        trace.canonical_version = CANONICAL_TRACE_VERSION.to_string();
        trace.previous_trace_hash = g.last_hash.clone();
        trace.trace_hash =
            trace_hash(trace).map_err(|e| AuditError::plain(format!("canonical hash: {e}")))?;
        let mut record = marshal_record(trace).map_err(|e| AuditError::plain(e.to_string()))?;
        if g.needs_separator {
            record.insert(0, b'\n');
        }
        record.push(b'\n');

        let mut pre_write_size = g
            .file
            .size()
            .map_err(|e| AuditError::plain(format!("stat audit log before append: {e}")))?;
        if self.rotate_bytes > 0
            && pre_write_size > 0
            && pre_write_size.saturating_add(record.len() as u64) >= self.rotate_bytes
        {
            match rotate_locked(&self.path, &mut g) {
                Ok(()) => {
                    pre_write_size = g.file.size().map_err(|e| {
                        AuditError::plain(format!("stat new active audit log before append: {e}"))
                    })?;
                }
                Err(RotateErr::Recoverable(msg)) => {
                    return Err(AuditError::plain(format!(
                        "rotate audit log before append: {msg}"
                    )));
                }
                Err(RotateErr::Uncertain(msg)) => {
                    return Err(poison_locked(
                        &mut g,
                        format!("audit pre-rotation failed before current trace write: {msg}"),
                        false,
                    ));
                }
            }
        }

        let (written, write_err) = match g.file.write_bytes(&record) {
            Ok(n) if n == record.len() => (n, None),
            Ok(n) => (
                n,
                Some(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            ),
            Err(e) => (0, Some(e)),
        };

        if let Some(err) = write_err {
            if let Err(rb_err) = rollback_locked(&mut g, pre_write_size) {
                let reason = format!(
                    "append failed after writing {written} of {} bytes ({err}); rollback to byte {pre_write_size} failed: {rb_err}",
                    record.len()
                );
                return Err(poison_locked(&mut g, reason, true));
            }
            g.current_bytes = pre_write_size;
            return Err(AuditError::plain(format!(
                "append audit record after writing {written} of {} bytes: {err} (partial write rolled back)",
                record.len()
            )));
        }

        let next_seq = g.append_seq + 1;
        let should_sync = force_durable
            || self.sync_mode == AuditSyncMode::Every
            || (self.sync_mode == AuditSyncMode::Interval
                && next_seq.is_multiple_of(self.sync_every));

        // Publish the new tail only on success or an indeterminate full write.
        // A successful rollback leaves the previous sequence and separator intact.
        let mut result = Ok(());
        if should_sync {
            if let Err(sync_err) = g.file.sync_all() {
                match rollback_locked(&mut g, pre_write_size) {
                    Ok(()) => {
                        g.current_bytes = pre_write_size;
                        return Err(AuditError::plain(format!(
                            "sync audit log: {sync_err} (full write rolled back durably to byte {pre_write_size})"
                        )));
                    }
                    Err(rb_err) => {
                        let reason = format!(
                            "full audit record write completed but durability sync failed ({sync_err}) and rollback could not be proven durable ({rb_err})"
                        );
                        result = Err(poison_locked(&mut g, reason, true));
                    }
                }
            }
        }
        g.current_bytes = pre_write_size + record.len() as u64;
        g.append_seq = next_seq;
        g.needs_separator = false;
        g.last_hash.clone_from(&trace.trace_hash);
        result
    }
}

enum RotateErr {
    Recoverable(String),
    Uncertain(String),
}

fn rotate_locked(active_path: &Path, g: &mut ChainState) -> Result<(), RotateErr> {
    g.file
        .sync_all()
        .map_err(|e| RotateErr::Recoverable(format!("sync before rotate: {e}")))?;
    g.file
        .close()
        .map_err(|e| RotateErr::Uncertain(format!("close before rotate: {e}")))?;

    let mut idx: u64 = 1;
    let rotated_path = loop {
        let cand = PathBuf::from(format!("{}.{idx}", active_path.display()));
        match fs::metadata(&cand) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => break cand,
            _ => {
                idx += 1;
                if idx > (1 << 20) {
                    reopen_path_best_effort(active_path, g);
                    return Err(RotateErr::Uncertain(format!(
                        "rotation index overflow (>{idx} existing rotations)"
                    )));
                }
            }
        }
    };

    if let Err(e) = (g.rotation.rename)(active_path, &rotated_path) {
        reopen_path_best_effort(active_path, g);
        return Err(RotateErr::Uncertain(format!(
            "rename to {}: {e}",
            rotated_path.display()
        )));
    }

    let mut fresh = match DiskAuditLog::open(active_path) {
        Ok(f) => f,
        Err(e) => {
            reopen_path_best_effort(&rotated_path, g);
            return Err(RotateErr::Uncertain(format!("open new active: {e}")));
        }
    };

    let sync_err = fresh.sync_all().err();
    g.file = Box::new(fresh);
    g.current_bytes = 0;

    if let Some(e) = sync_err {
        return Err(RotateErr::Uncertain(format!(
            "sync new active audit file: {e}"
        )));
    }

    let dir = active_path.parent().unwrap_or_else(|| Path::new("."));
    if let Err(e) = (g.rotation.sync_dir)(dir) {
        return Err(RotateErr::Uncertain(format!(
            "sync audit rotation directory: {e}"
        )));
    }

    eprintln!("tg-proxy: rotated audit log -> {}", rotated_path.display());
    Ok(())
}

fn reopen_path_best_effort(path: &Path, g: &mut ChainState) {
    match DiskAuditLog::open(path) {
        Ok(f) => {
            g.current_bytes = f.size().unwrap_or(0);
            g.file = Box::new(f);
        }
        Err(e) => {
            eprintln!(
                "tg-proxy: audit re-open {:?} after failed rotation: {e}",
                path
            );
        }
    }
}

fn rollback_locked(g: &mut ChainState, pre_write_size: u64) -> Result<(), String> {
    let f = &mut g.file;
    f.truncate(pre_write_size)
        .map_err(|e| format!("truncate: {e}"))?;
    f.sync_all().map_err(|e| format!("sync: {e}"))?;
    let actual = f.size().map_err(|e| format!("verify size: {e}"))?;
    if actual != pre_write_size {
        return Err(format!("verify size: got {actual}, want {pre_write_size}"));
    }
    Ok(())
}

fn poison_locked(g: &mut ChainState, reason: String, indeterminate: bool) -> AuditError {
    let msg = format!("audit writer poisoned: {reason}");
    g.poison_reason = Some(msg.clone());
    AuditError {
        msg,
        poisoned: true,
        indeterminate,
    }
}

/// Scans newest-first (reversing `tg_audit::rotation_set_oldest_first`) to recover
/// the tail `Trace` and whether it lacks a trailing LF.
pub fn recover_audit_tail(active_path: &Path) -> Result<Option<(Trace, bool)>, String> {
    let mut paths = match rotation_set_oldest_first(active_path) {
        Ok(p) => p,
        Err(tg_audit::Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("list audit rotation set {:?}: {e}", active_path)),
    };
    paths.reverse();

    for path in paths {
        let mut f = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("open audit log {:?}: {e}", path)),
        };

        let mut reader = BufReader::with_capacity(1 << 20, &f);
        let mut last: Option<Trace> = None;
        loop {
            match read_scan_line(&mut reader) {
                LineRead::Eof => break,
                LineRead::TooLong => {
                    return Err(format!(
                        "scan audit log {:?}: bufio.Scanner: token too long",
                        path
                    ));
                }
                LineRead::Io(e) => return Err(format!("scan audit log {:?}: {e}", path)),
                LineRead::Line(line) => {
                    if line.len() > MAX_TRACE_RECORD_BYTES {
                        return Err(format!(
                            "audit log {:?} contains a record exceeding {MAX_TRACE_RECORD_BYTES} bytes - repair or rotate it before restarting",
                            path
                        ));
                    }
                    if line.is_empty() {
                        continue;
                    }
                    let t = parse_trace_go_json(&line).map_err(|e| {
                        format!(
                            "audit log {:?} contains an unparseable line - repair or rotate it before restarting: {e}",
                            path
                        )
                    })?;
                    last = Some(t);
                }
            }
        }

        if let Some(t) = last {
            let needs_sep = needs_record_separator(&mut f)
                .map_err(|e| format!("inspect audit log {:?} tail delimiter: {e}", path))?;
            return Ok(Some((t, needs_sep)));
        }
    }
    Ok(None)
}

fn verify_full_audit_chain(active_path: &Path) -> Result<(), String> {
    let report =
        verify_file(active_path).map_err(|e| format!("startup audit chain verification: {e}"))?;
    if !report.intact {
        return Err(format!(
            "audit chain integrity check failed at line {} ({}): {} - refusing to start (run `tg verify -file {}` for the full report)",
            report.first_failure_at,
            active_path.display(),
            report.failure_reason,
            active_path.display()
        ));
    }
    Ok(())
}

fn short_hash(h: &str) -> String {
    if h.is_empty() {
        "(empty)".into()
    } else if h.len() <= 19 {
        h.into()
    } else {
        format!("{}...", &h[..19])
    }
}
