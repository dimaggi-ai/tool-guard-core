#![forbid(unsafe_code)]

//! Tool Guard 0.8.1-compatible audit log: canonical forms v1 and v2, SHA-256
//! hash chain, streaming verification, filtered export, and locked writer.

mod base64;
mod canonical;
mod error;
mod export;
pub mod go_json;
mod receipt;
mod time;
mod trace;
pub mod verify;
mod writer;

pub use canonical::{
    canonical, marshal_record, sha256_prefixed, stamp_provenance, trace_hash, verify_trace_hash,
    CANONICAL_TRACE_VERSION, CANONICAL_VERSION_V1, CANONICAL_VERSION_V2, MAX_TRACE_RECORD_BYTES,
    MAX_TRACE_RECORD_SCAN_BYTES,
};
pub use error::Error;
pub use export::{export_file, export_reader, ExportFilter};
pub use go_json::parse_trace_go_json;
pub use receipt::{new_decision_receipt, DecisionReceipt};
pub use time::Timestamp;
pub use trace::{
    Citation, DeepEvalRecord, RuleResult, Trace, ACTION_ALLOWED, ACTION_ALLOWED_SHADOW,
    ACTION_DENIED, ACTION_ESCALATED, ACTION_FLAGGED, DECISION_ALLOWED, DECISION_DENIED,
    DECISION_ESCALATED, DECISION_FLAGGED, EFFECT_ALLOW, EFFECT_DENY, EFFECT_ESCALATE, EFFECT_FLAG,
    MODE_ENFORCEMENT, MODE_SHADOW,
};
pub use verify::{needs_record_separator, rotation_set_oldest_first, verify, verify_file, Report};
pub use writer::{
    acquire_exclusive_lock, real_path, resolve_log_path, trim_torn_tail, AuditLock, Writer,
};
