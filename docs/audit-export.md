# Exporting audit records

`tg export` streams Tool Guard's append-only audit log as JSON Lines (JSONL):
one complete decision trace per line, with no array wrapper. It reads the
existing audit store and never modifies, truncates, or rotates it.

```bash
tg export -file /var/lib/tool-guard/decisions.jsonl --format jsonl
```

The command discovers rotated siblings through the same rules as `tg verify`
and reads them oldest-first. Before writing any record to stdout, it verifies
the entire captured rotation set and its SHA-256 links. A missing, malformed,
or tampered source exits non-zero with no partial export.

## Command contract

```text
tg export -file DECISIONS.jsonl [-format jsonl]
          [-since RFC3339] [-until RFC3339]
          [-policy ID] [-action ACTION]
```

| Option | Meaning |
|---|---|
| `-file` | Active audit path. Required. Numbered rotated siblings are included automatically. |
| `-format` | Output format. `jsonl` is the default and currently the only supported value. |
| `-since` | Include records whose `timestamp` is equal to or later than this RFC 3339 timestamp. |
| `-until` | Include records whose `timestamp` is earlier than this RFC 3339 timestamp. The boundary is exclusive. |
| `-policy` | Include a record when any `rule_results[].policy_id` exactly matches. Repeat the option or comma-separate IDs for OR. |
| `-action` | Match `action_taken`: `allowed`, `denied`, `escalated`, `flagged`, or `allowed_shadow`. Repeat or comma-separate for OR. |

Different filter dimensions combine with AND. This example selects denied or
escalated decisions that matched either policy during a half-open UTC window:

```bash
tg export -file /var/lib/tool-guard/decisions.jsonl \
  --since 2026-08-25T00:00:00Z \
  --until 2026-08-26T00:00:00Z \
  --policy pol-refund-cap,pol-sanctions \
  --action denied --action escalated
```

An intact source with no matching records is successful and writes an empty
stream. Policy IDs are case-sensitive. Action values are normalized to lower
case. Timestamps accept RFC 3339 fractional seconds and are compared as
instants.

Exit status is `0` for a successful export (including no matches), `1` for a
source, integrity, decoding, or output error, and `2` for invalid arguments.
Diagnostics go to stderr; stdout contains JSONL only.

## Record schema and version stamps

Every line is the complete JSON representation of a `DecisionTrace`, not a
projection. Its major field groups are:

| Group | Fields |
|---|---|
| Identity and call | `trace_id`, `timestamp`, `org_id`, `envelope_id`, `agent_id`, `session_id`, `tool_name`, `tool_group` |
| Result | `decision`, `action_taken`, `decision_reason`, `mode`, counters, `rule_results`, citation and escalation fields |
| Integrity | `trace_hash`, `previous_trace_hash`, `signed_by` |
| Provenance | `engine_version`, `policy_set_hash`, `schema_version` |
| Evidence and timing | redacted parameters, context snapshot, evaluation duration, and optional model-usage/deep-evaluation fields |

New records use canonical audit schema `v3`. Their `engine_version`,
`policy_set_hash`, and `schema_version` values are inside the canonical hash,
so changing a version stamp breaks verification. `policy_set_hash` is a
`sha256:<64 lowercase hex characters>` digest of the normalized loaded policy
set. Legacy v1 records omit all three provenance fields; mixed v1/v2/v3 chains
remain readable and verifiable, and versions may only rise within a chain.
Consumers should treat unknown fields as additive and branch on
`schema_version`, interpreting an absent value as the legacy v1
representation.

v3 is v2 with ten fields added to the canonical hash. The first is
`judge_evaluations`, the record of every `llm_classify` judge call (see
below). The other nine are the fields v1 and v2 recorded outside the hash:
`parameters_redacted`, `context_snapshot`, `escalation_id`, `escalated_at`,
`resolved_at`, `resolution`, `agent_tokens_in`, `agent_tokens_out` and
`agent_llm_cost_usd`. Every v2 field keeps its name, order and encoding. A v3
record without judge calls commits an empty list. A v2 or v1 record that
carries `judge_evaluations` fails verification, so a judge record cannot sit
outside the hash.

So in a v3 record, editing any field breaks verification. `tg verify` also
rejects a v3 record that carries a top-level key `DecisionTrace` does not
define, and a record of any version that repeats a key, including the same
key in another letter case: the Go JSON decoder keeps one of the values, so
the hash would cover a value other readers may not see. For v1 and v2 records,
the report's `note` names the keys outside the hash and the unknown keys,
with the number of records that carry each; `intact` does not cover those
values. Records written by an unreleased 0.9.0 build before the
nine fields were added do not verify with this build.

## Policy judge records (`llm_classify`)

Each `llm_classify` call the engine makes leaves one entry in
`judge_evaluations`, whether the rule fired or not. The safe verdicts are the
denominator of the judge's error rate; without them a deny count says nothing
about how often the judge is wrong.

| Field | Meaning |
|---|---|
| `rule_id`, `policy_id`, `policy_version` | The rule that called the judge. |
| `backend` | `ollama`, `systemone`, or `hook` (a classifier installed in-process for tests or dry runs). |
| `status` | `ok` (the judge answered with a label from the closed set), `unavailable` (no connection, DNS failure, HTTP 408/429/5xx, image fetch failed, System One client not configured), `timeout` (no answer within `timeout_seconds`), `refused` (the model gave an empty answer, or the endpoint answered another 4xx), `malformed` (the answer could not be read, named a label outside the closed set, or the call had no text to judge). |
| `verdict` | `forbidden` or `safe` when `status` is `ok` and the confidence is at least 0.6; otherwise `none`. |
| `category`, `confidence` | The label the judge chose and its confidence. Empty unless `status` is `ok`. |
| `model`, `prompt_template_version`, `prompt_sha256` | The model named in the policy, and the version and SHA-256 of the prompt template as sent: labels filled in, judged text left out. |
| `latency_ms` | Wall time of the judge call. |
| `error_class` | Why there was no verdict, for example `connection_refused`, `http_503`, `deadline_exceeded`, `unknown_label`, `below_confidence_floor`. Empty for a verdict. |
| `input_hmac`, `input_key_id` | Keyed hash of the judged text (see below) and the id of the key. |
| `fired` | Whether this call made the condition match. Every outcome except an `ok` `safe` verdict fires: `llm_classify` fails closed. |

`tg verify` rejects a record whose judge entry names a `category` or a
`verdict` other than `none` while `status` is not `ok`, a failure without an
`error_class`, a `safe` verdict that fired, or a confidence outside 0 to 1.
An outage cannot be recorded as a classification.

The judged text is never written to the chain. The record's
`evaluation_duration_ms` is the wall time of the whole evaluation; it is 0
only when no policy evaluation ran (a protected-path or load-error decision),
so a zero always means no judge ran.

To count judge outcomes per rule, for example to estimate a false-positive
rate after labelling a sample:

```bash
jq -r '.judge_evaluations[]? | [.rule_id, .status, .verdict] | @tsv' decisions.jsonl | sort | uniq -c
```

### The judge input key

`input_hmac` is `hmac-sha256:` followed by HMAC-SHA256 under a key the guard
keeps. It is not a plain SHA-256: a short command such as `cat ~/.ssh/id_rsa`
can be recovered from a plain hash by guessing, and the chain is kept for a
long time and may leave the machine. Equal inputs under one key give equal
hashes, so repeated inputs can be counted and an operator who holds the key
can check whether a record was made for a given text.

`tg hook -audit-log FILE` keeps the secret in `FILE.judge-key` (32 random
bytes as hex, mode 0600), created by the first hook call that writes to the
log. The key for one policy set is

    key = HMAC-SHA256(secret, "tool-guard judge input key v1" || 0x00 || policy_set_hash)

and the recorded hash is

    input_hmac = HMAC-SHA256(key, len(text) || text || len(image_url) || image_url)

with each length an 8-byte big-endian integer. `input_key_id` is the first 16
hex digits of SHA-256("tool-guard judge input key id v1" || 0x00 || key); it
names the key without revealing it. Because the
key depends on `policy_set_hash`, any change to the loaded policies starts a
new key: hashes match across restarts, not across policy edits.

Anyone who can read the secret can test guesses against every record, so
treat it like the audit log itself: keep it out of evidence packs (`tg export`
copies only the JSONL), back it up separately if you want to match old
records later, and keep agents from reading it, for example with
`-protect-read-path FILE.judge-key`. If the hook cannot read or create the
secret it says so on stderr and writes records without `input_hmac`; the
decision does not change.

`tg-proxy -audit-log FILE` keeps its secret in the same way. It derives the key
when it loads the policies and replaces both together on a reload. If it cannot
read or create the secret, it logs the error and writes records without
`input_hmac` until a reload succeeds.

To rotate the key, move `FILE.judge-key` away (or delete it); the next hook
call, or the next policy reload of `tg-proxy`, creates a new secret. Rotation does not touch the chain: old records keep
their `input_hmac` and `input_key_id`, and `tg verify` still passes, because
the hash chain does not depend on the key. What changes is linkability: the
same text gets a different `input_hmac` after rotation, so group by
`input_key_id` when counting repeats. To test an old record against a
candidate text you need the secret that was in place when it was written; if
you delete that secret, the old hashes can no longer be linked to any text by
anyone.

The exporter preserves each selected source JSON line byte-for-byte (apart
from omitting blank lines and writing a terminating newline). An unfiltered
export is therefore a portable copy that `tg verify` can check again. A
filtered export deliberately retains each record's original
`previous_trace_hash`; when filters skip an intermediate record, the result is
not a standalone contiguous chain. Its integrity guarantee comes from the
full source verification performed before selection.

## Snapshot and concurrent writes

At startup, the exporter opens the rotation set, captures each file's length,
and verifies those exact byte ranges. Records appended after that snapshot are
left for the next run. If a captured file shrinks during verification, export
fails. Keep normal audit files append-only and coordinate external rotation
with the proxy; the exporter does not lock or mutate the store.

## Standard pipeline examples

Count exported decisions with `jq`:

```bash
tg export -file /var/lib/tool-guard/decisions.jsonl \
  --since 2026-08-25T00:00:00Z \
  | jq -s 'group_by(.action_taken) |
      map({action: .[0].action_taken, count: length})'
```

Forward each intact JSON record to the host's configured syslog pipeline:

```bash
tg export -file /var/lib/tool-guard/decisions.jsonl |
while IFS= read -r record; do
  logger -t tool-guard-audit -- "$record"
done
```

Configure the host's syslog daemon or collector to forward the
`tool-guard-audit` facility to the destination SIEM. The loop is intentionally
generic: Tool Guard does not embed credentials, vendor SDKs, or delivery
retries. For incremental scheduled exports, store the last successfully
delivered timestamp externally and pass it back with `--since`; downstream
deduplication should use `trace_id` because `--since` includes its boundary.

## Pruned inputs

Export rejects a [pruned input](audit-prune.md) unless `-allow-pruned` or
`-checkpoint-hash` is given. With opt-in it verifies the input, then skips
its checkpoint.
Only retained decision traces are exported. The exported suffix has no genesis
anchor and is not a standalone verifiable chain. Keep the pruned file for
verification.
