use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::canonical::MAX_TRACE_RECORD_BYTES;
use crate::error::Error;
use crate::go_json::{parse_export_view_go_json, ExportView};
use crate::time::Timestamp;
use crate::trace::{
    ACTION_ALLOWED, ACTION_ALLOWED_SHADOW, ACTION_DENIED, ACTION_ESCALATED, ACTION_FLAGGED,
};
use crate::verify::{read_scan_line, rotation_set_oldest_first, verify, LineRead, MultiReader};

/// Filter parameters for `tg export`.
#[derive(Debug, Clone, Default)]
pub struct ExportFilter {
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    pub policies: BTreeSet<String>,
    pub actions: BTreeSet<String>,
}

impl ExportFilter {
    /// Parses and validates the export filters.
    /// `policies` and `actions` accept repeated or comma-separated selector strings.
    pub fn parse(
        since_raw: Option<&str>,
        until_raw: Option<&str>,
        policy_args: &[String],
        action_args: &[String],
    ) -> Result<Self, Error> {
        let since = parse_opt_timestamp("-since", since_raw)?;
        let until = parse_opt_timestamp("-until", until_raw)?;
        if let (Some(s), Some(u)) = (since, until) {
            if s >= u {
                return Err(Error::InvalidFilter(
                    "-until must be after -since".to_string(),
                ));
            }
        }

        let policies = split_selectors(policy_args)?.into_iter().collect();
        let mut actions = BTreeSet::new();
        for raw in split_selectors(action_args)? {
            let lower = raw.to_ascii_lowercase();
            match lower.as_str() {
                ACTION_ALLOWED
                | ACTION_DENIED
                | ACTION_ESCALATED
                | ACTION_FLAGGED
                | ACTION_ALLOWED_SHADOW => {
                    actions.insert(lower);
                }
                _ => {
                    return Err(Error::InvalidFilter(format!(
                        "unknown -action {raw:?} (must be allowed|denied|escalated|flagged|allowed_shadow)"
                    )));
                }
            }
        }

        Ok(Self {
            since,
            until,
            policies,
            actions,
        })
    }

    /// Evaluates whether a decoded export view passes all active filter criteria.
    fn matches(&self, view: &ExportView) -> bool {
        self.since.is_none_or(|since| view.timestamp >= since)
            && self.until.is_none_or(|until| view.timestamp < until)
            && (self.actions.is_empty() || self.actions.contains(&view.action_taken))
            && (self.policies.is_empty()
                || view.policy_ids.iter().any(|id| self.policies.contains(id)))
    }
}

fn parse_opt_timestamp(flag_name: &str, raw: Option<&str>) -> Result<Option<Timestamp>, Error> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let ts = Timestamp::parse_rfc3339(trimmed)
        .map_err(|e| Error::InvalidFilter(format!("{flag_name} must be RFC3339: {e}")))?;
    Ok(Some(ts.to_utc()))
}

fn split_selectors(raw_args: &[String]) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    for arg in raw_args {
        for part in arg.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return Err(Error::InvalidFilter(
                    "selector values must not be empty".to_string(),
                ));
            }
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

/// Streams filtered original JSONL lines from a pre-verified reader, preserving raw line bytes.
pub fn export_reader(
    mut reader: impl BufRead,
    filter: &ExportFilter,
    out: &mut impl Write,
) -> Result<(), Error> {
    let mut writer = BufWriter::new(out);
    loop {
        let raw = match read_scan_line(&mut reader) {
            LineRead::Eof => break,
            LineRead::TooLong => {
                return Err(Error::RecordTooLarge {
                    size: MAX_TRACE_RECORD_BYTES + 1,
                    max: MAX_TRACE_RECORD_BYTES,
                });
            }
            LineRead::Io(e) => return Err(Error::Io(e)),
            LineRead::Line(bytes) => bytes,
        };
        if raw.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if raw.len() > MAX_TRACE_RECORD_BYTES {
            return Err(Error::RecordTooLarge {
                size: raw.len(),
                max: MAX_TRACE_RECORD_BYTES,
            });
        }
        let view = parse_export_view_go_json(&raw)?;
        if !filter.matches(&view) {
            continue;
        }
        writer.write_all(&raw)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

/// Snapshot of one file in the rotation set, removed on drop so export verifies
/// and streams the exact same bytes even under concurrent appends or rewrites.
struct FileSnapshot {
    file: File,
    temp_path: PathBuf,
}

impl Drop for FileSnapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp_path);
    }
}

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

fn snapshot_file(path: &Path) -> Result<FileSnapshot, Error> {
    let src = File::open(path)?;
    let size = src.metadata()?.len();

    let pid = std::process::id();
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_dir = std::env::temp_dir();

    let mut attempt = 0u32;
    let (file, temp_path) = loop {
        let candidate = temp_dir.join(format!("tg-audit-snap-{pid}-{seq}-{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(e) => return Err(Error::Io(e)),
        }
    };

    let mut snapshot = FileSnapshot { file, temp_path };
    io::copy(&mut src.take(size), &mut snapshot.file)?;
    snapshot.file.rewind()?;
    Ok(snapshot)
}

/// Snapshots the rotation set for `active_path`, verifies the entire hash chain first,
/// and streams matching original JSONL lines to `out`. Writes nothing if verification fails.
pub fn export_file(
    active_path: &Path,
    filter: &ExportFilter,
    out: &mut impl Write,
) -> Result<(), Error> {
    let paths = rotation_set_oldest_first(active_path)?;
    let mut snapshots = Vec::with_capacity(paths.len());
    for p in &paths {
        snapshots.push(snapshot_file(p)?);
    }

    // Verify full chain over the immutable snapshot files.
    let mut verify_handles = Vec::with_capacity(snapshots.len());
    for snap in &snapshots {
        let mut dup = snap.file.try_clone()?;
        dup.rewind()?;
        verify_handles.push(dup);
    }
    let report = verify(BufReader::with_capacity(
        1 << 20,
        MultiReader::new(verify_handles),
    ));
    if !report.intact {
        return Err(Error::BrokenChain {
            line: report.first_failure_at,
            reason: report.failure_reason,
        });
    }

    // Rewind each snapshot and stream matching original lines.
    for snap in &mut snapshots {
        snap.file.rewind()?;
        let reader = BufReader::with_capacity(1 << 20, &mut snap.file);
        export_reader(reader, filter, out)?;
    }
    Ok(())
}
