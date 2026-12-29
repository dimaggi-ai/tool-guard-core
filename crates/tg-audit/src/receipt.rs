use serde::{Deserialize, Serialize};

use crate::canonical::{effective_canonical_version, verify_trace_hash};
use crate::time::Timestamp;
use crate::trace::Trace;

const RECEIPT_VERSION: &str = "1";
const HASH_ALGORITHM_SHA256: &str = "sha256";
const INTEGRITY_MODEL_HASH_CHAIN: &str = "hash-chain";
const RECEIPT_URN_PREFIX: &str = "urn:tool-guard:trace";

/// Correlation reference to one trace appended to an audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReceipt {
    pub receipt_version: String,
    pub trace_id: String,
    pub trace_hash: String,
    pub hash_algorithm: String,
    pub canonical_trace_version: String,
    pub integrity_model: String,
    pub decision: String,
    pub action_taken: String,
    pub timestamp: Timestamp,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    pub receipt_uri: String,
}

/// Derives a DecisionReceipt from an already-hashed trace, or returns None if incomplete/invalid.
pub fn new_decision_receipt(trace: &Trace) -> Option<DecisionReceipt> {
    if trace.trace_id.trim().is_empty()
        || trace.timestamp.is_zero()
        || trace.decision.is_empty()
        || trace.action_taken.is_empty()
    {
        return None;
    }
    let version = effective_canonical_version(trace);
    // Recomputing checks the version and the entire prefixed digest.
    if !verify_trace_hash(trace).ok()? {
        return None;
    }
    Some(DecisionReceipt {
        receipt_version: RECEIPT_VERSION.to_string(),
        trace_id: trace.trace_id.clone(),
        trace_hash: trace.trace_hash.clone(),
        hash_algorithm: HASH_ALGORITHM_SHA256.to_string(),
        canonical_trace_version: version.to_string(),
        integrity_model: INTEGRITY_MODEL_HASH_CHAIN.to_string(),
        decision: trace.decision.clone(),
        action_taken: trace.action_taken.clone(),
        timestamp: trace.timestamp,
        issuer: trace.signed_by.clone(),
        receipt_uri: format!("{RECEIPT_URN_PREFIX}:{version}:{}", trace.trace_hash),
    })
}
