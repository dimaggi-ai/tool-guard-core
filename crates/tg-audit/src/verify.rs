use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canonical::{
    effective_canonical_version, trace_hash, CANONICAL_VERSION_V1, CANONICAL_VERSION_V2,
    MAX_TRACE_RECORD_BYTES, MAX_TRACE_RECORD_SCAN_BYTES,
};
use crate::error::Error;
use crate::go_json::parse_trace_go_json_strict;

/// Result of streaming chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub intact: bool,
    pub records: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_trace_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tail_hash: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub first_failure_at: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failure_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl Default for Report {
    fn default() -> Self {
        Self {
            intact: true,
            records: 0,
            first_trace_id: String::new(),
            tail_hash: String::new(),
            first_failure_at: 0,
            failure_reason: String::new(),
            note: String::new(),
        }
    }
}

fn fail_at(mut rep: Report, line: usize, reason: String) -> Report {
    rep.intact = false;
    rep.first_failure_at = line;
    rep.failure_reason = reason;
    rep
}

/// Reads one line matching Go's bufio.Scanner(ScanLines) with MAX_TRACE_RECORD_SCAN_BYTES limit.
pub enum LineRead {
    Line(Vec<u8>),
    Eof,
    TooLong,
    Io(io::Error),
}

pub fn read_scan_line(reader: &mut impl BufRead) -> LineRead {
    let mut line = Vec::new();
    let max_scan = MAX_TRACE_RECORD_SCAN_BYTES;
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return LineRead::Io(e),
        };
        if available.is_empty() {
            if line.is_empty() {
                return LineRead::Eof;
            }
            break;
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let end = newline.unwrap_or(available.len());
        let consumed = end + usize::from(newline.is_some());
        if line.len() + consumed > max_scan {
            reader.consume(consumed);
            return LineRead::TooLong;
        }
        line.extend_from_slice(&available[..end]);
        reader.consume(consumed);
        if newline.is_some() {
            break;
        }
    }
    // ScanLines also strips a trailing CR at EOF.
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    LineRead::Line(line)
}

/// Replays a JSONL stream of traces and verifies hashes, chain links, version
/// monotonicity, and size limits.
pub fn verify(mut log: impl BufRead) -> Report {
    let mut rep = Report::default();
    let mut prev_hash = String::new();
    let mut seen_v2 = false;
    let mut line: usize = 0;

    loop {
        let raw = match read_scan_line(&mut log) {
            LineRead::Eof => break,
            LineRead::TooLong => {
                return fail_at(rep, line, "scan: bufio.Scanner: token too long".to_string());
            }
            LineRead::Io(e) => {
                return fail_at(rep, line, format!("scan: {e}"));
            }
            LineRead::Line(bytes) => bytes,
        };
        line += 1;

        if raw.len() > MAX_TRACE_RECORD_BYTES {
            return fail_at(
                rep,
                line,
                format!("record exceeds {MAX_TRACE_RECORD_BYTES} bytes"),
            );
        }
        if raw.is_empty() {
            continue;
        }

        let trace = match parse_trace_go_json_strict(&raw) {
            Ok(t) => t,
            Err(e) => return fail_at(rep, line, format!("parse JSON: {e}")),
        };

        let version = effective_canonical_version(&trace);
        if seen_v2 && version == CANONICAL_VERSION_V1 {
            return fail_at(
                rep,
                line,
                format!("canonical version downgrade from {CANONICAL_VERSION_V2} to {version}"),
            );
        }
        seen_v2 |= version == CANONICAL_VERSION_V2;

        if rep.records == 0 {
            rep.first_trace_id = trace.trace_id.clone();
            if !trace.previous_trace_hash.is_empty() {
                return fail_at(
                    rep,
                    line,
                    format!(
                        "genesis previous_trace_hash must be empty, got {:?}",
                        trace.previous_trace_hash
                    ),
                );
            }
        } else if trace.previous_trace_hash != prev_hash {
            return fail_at(
                rep,
                line,
                format!(
                    "previous_trace_hash {:?} does not match prior tail {:?}",
                    trace.previous_trace_hash, prev_hash
                ),
            );
        }

        let want = match trace_hash(&trace) {
            Ok(h) => h,
            Err(e) => return fail_at(rep, line, format!("canonical recompute: {e}")),
        };
        if trace.trace_hash != want {
            return fail_at(
                rep,
                line,
                format!(
                    "trace_hash {:?} does not match canonical recomputation {:?}",
                    trace.trace_hash, want
                ),
            );
        }

        prev_hash = trace.trace_hash;
        rep.records += 1;
    }

    rep.tail_hash = prev_hash;
    rep
}

/// Lists the rotation set for `active_path` in chain order (oldest rotated sibling
/// `<active>.1`, `<active>.2`, ... first, active file last), matching RotationSetOldestFirst.
pub fn rotation_set_oldest_first(active_path: &Path) -> Result<Vec<PathBuf>, Error> {
    let dir = match active_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let base = active_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid active audit path",
            ))
        })?;
    let prefix = format!("{base}.");

    let mut rotated: Vec<(i64, PathBuf)> = Vec::new();
    match fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if let Some(suffix) = name_str.strip_prefix(&prefix) {
                    if let Ok(idx) = suffix.parse::<i64>() {
                        rotated.push((idx, entry.path()));
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::Io(e)),
    }
    rotated.sort_by_key(|(idx, _)| *idx);

    let mut out: Vec<PathBuf> = rotated.into_iter().map(|(_, p)| p).collect();
    match fs::metadata(active_path) {
        Ok(_) => out.push(active_path.to_path_buf()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::Io(e)),
    }
    if out.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no audit log files found (active {:?} absent, no rotation siblings)",
                active_path
            ),
        )));
    }
    Ok(out)
}

/// Checks whether the next record needs a leading LF. Preserves the file offset.
pub fn needs_record_separator(file: &mut File) -> Result<bool, Error> {
    let size = file.metadata()?.len();
    if size == 0 {
        return Ok(false);
    }
    let saved = file.stream_position()?;
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    file.seek(SeekFrom::Start(saved))?;
    Ok(last[0] != b'\n')
}

/// Concatenates multiple readers sequentially (like io.MultiReader in Go).
pub(crate) struct MultiReader {
    readers: Vec<File>,
    idx: usize,
}

impl MultiReader {
    pub(crate) fn new(readers: Vec<File>) -> Self {
        Self { readers, idx: 0 }
    }
}

impl Read for MultiReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.idx < self.readers.len() {
            let n = self.readers[self.idx].read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            self.idx += 1;
        }
        Ok(0)
    }
}

/// Verifies an audit log file and any rotated siblings `<file>.1..N` oldest-first,
/// matching `tg verify -file`.
pub fn verify_file(active_path: &Path) -> Result<Report, Error> {
    let paths = rotation_set_oldest_first(active_path)?;
    let mut files = Vec::with_capacity(paths.len());
    for p in &paths {
        files.push(File::open(p)?);
    }
    let reader = BufReader::with_capacity(1 << 20, MultiReader::new(files));
    let mut rep = verify(reader);
    if paths.len() > 1 {
        let names: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
        rep.note = format!(
            "walked {} files (rotation set): [{}]",
            paths.len(),
            names.join(" ")
        );
    }
    Ok(rep)
}
