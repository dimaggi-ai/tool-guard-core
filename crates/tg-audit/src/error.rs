use std::fmt;
use std::io;

/// Errors returned by audit canonicalization, verification, export, and writing.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Json(String),
    Timestamp(String),
    Canonical(String),
    Provenance(String),
    RecordTooLarge { size: usize, max: usize },
    LockTimeout { path: String, wait_ms: u64 },
    BrokenChain { line: usize, reason: String },
    InvalidFilter(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Json(msg) => write!(f, "json: {msg}"),
            Error::Timestamp(msg) => write!(f, "timestamp: {msg}"),
            Error::Canonical(msg) => write!(f, "{msg}"),
            Error::Provenance(msg) => write!(f, "{msg}"),
            Error::RecordTooLarge { size, max } => {
                write!(f, "audit record is {size} bytes; maximum is {max}")
            }
            Error::LockTimeout { path, wait_ms } => {
                write!(f, "audit: could not acquire lock {path} within {wait_ms}ms")
            }
            Error::BrokenChain { line, reason } => {
                write!(f, "existing audit chain failed at line {line}: {reason}")
            }
            Error::InvalidFilter(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e.to_string())
    }
}
