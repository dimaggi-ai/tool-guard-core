# Operating tg-proxy in production

A reference for setting up, monitoring, and maintaining a Tool Guard
proxy under production load.

The `coding_agent_secret_egress` policy checks text for known key formats and
listed URLs. In a shell command, the host carve-out holds only when a listed
URL is the one URL in the command, the command has no comment, and no other
word reads as a host name or an IP address. The check reads text. A command
can still send a known key to an unlisted host that it builds from a variable
or reaches through a redirect.
Do not rely on this policy to restrict shell network destinations.

## Deployment shapes

### Single-binary on a VM

The simplest deployment: copy `bin/tg-proxy` to the host, write a
systemd unit, and load the policies from a directory mounted
read-only.

```ini
# /etc/systemd/system/tg-proxy.service
[Unit]
Description=Tool Guard Core policy decision service
After=network-online.target

[Service]
Type=simple
User=tgproxy
Group=tgproxy
WorkingDirectory=/var/lib/tg-proxy
ExecStart=/usr/local/bin/tg-proxy \
  -listen 127.0.0.1:9090 \
  -policy-dir /etc/tg-proxy/policies \
  -audit-log /var/lib/tg-proxy/audit/decisions.jsonl \
  -default-mode enforcement \
  -fail-closed=true \
  -unknown-tools-deny=true \
  -rate-limit-rps 20 \
  -rate-limit-burst 100 \
  -velocity-track \
  -audit-sync-mode interval \
  -audit-sync-every 10 \
  -audit-rotate-bytes 104857600 \
  -approver-token-file /etc/tg-proxy/approver.token \
  -max-envelope-depth 32
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
ProtectSystem=full
ProtectHome=true
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

After `systemctl daemon-reload && systemctl enable --now tg-proxy`,
the proxy reads `/etc/tg-proxy/policies/*.yaml`, fail-closes if any
policy file is malformed, and writes the audit log to
`/var/lib/tg-proxy/audit/`.

### Velocity tracking (amount fragmentation)

`-velocity-track` makes the proxy maintain a per-key sliding window of
monetary actions and inject the trailing 1h/24h sum and count into
`context.verified.agent_velocity.*` before evaluation. A policy then
closes the amount-fragmentation bypass with an ordinary threshold rule
(see [`policies/refund_velocity_cap.yaml`](../policies/refund_velocity_cap.yaml)):

```yaml
conditions:
  field: context.verified.agent_velocity.monetary_sum_1h
  operator: gt
  value: 5000        # deny once the 1h refund total would cross $5k
```

Notes:

- The injected sum **includes the prospective call**, so a `> cap` rule
  denies the call that crosses the line. Only calls that actually proceed
  (allow / flag) are recorded into the window — denied attempts never
  inflate it.
- The proxy **never overwrites** a caller-supplied `agent_velocity`
  block. If you already compute rolling totals from a ledger, keep
  sending them and leave `-velocity-track` off; the two are mutually
  exclusive per request.
- State is in-memory, keyed by `-velocity-key-by` (agent_id by default),
  bounded (100k keys, 30-min idle eviction) exactly like the rate
  limiter. It does **not** survive a restart — for durable cross-restart
  aggregates, supply the totals yourself. `tg_proxy_velocity_keys` in
  `/metrics` reports the live key count.

### Docker / Kubernetes

The shipped `Dockerfile` produces a distroless-nonroot image with
`tg-proxy` as the default entrypoint and `tg` also on `PATH`. Multi-stage;
the final image is ~37 MB (~12 MB `tg-proxy` + ~23 MB `tg` statically linked
on `distroless/static-debian12:nonroot`).

```sh
docker build -t tool-guard-core:0.9.0 .
docker run --rm \
  -p 9090:9090 \
  -v "$(pwd)/policies:/policies:ro" \
  -v "$(pwd)/audit:/var/lib/tg" \
  tool-guard-core:0.9.0 \
  -policy-dir /policies \
  -audit-log /var/lib/tg/decisions.jsonl \
  -listen :9090
```

For Kubernetes, mount the policy directory as a ConfigMap (or a
git-sync sidecar for live edits) and the audit-log directory as a
PersistentVolumeClaim. Run with `readinessProbe` against `/readyz`
(returns 200 once at least one policy is loaded) and
`livenessProbe` against `/healthz`.

### Behind an API gateway

If a tool runs inside a managed agent runtime (LangChain on
Cloud Run, MCP servers on Fly.io, etc.), point the runtime's
tool-call interceptor at `tg-proxy`'s `/evaluate`. The proxy
returns `200 OK` with `decision: allowed` to pass-through, `200`
with `denied`, or `202 Accepted` with a `poll_url` for escalations.

The proxy is stateless beyond its in-memory escalation store and
the on-disk audit chain. It scales horizontally - N proxies
sharing the same policy directory and writing to N independent
audit logs. Each log is its own hash chain: run `tg verify` against
each file separately. There is no tooling to merge or cross-link
independent chains.

### Network exposure and authentication

`tg-proxy` has **no built-in authentication or TLS**. `/evaluate`,
`/reload`, `/policies`, `/metrics`, and the read-only escalation
listing are all unauthenticated; `/evaluate` and the audit log carry
tool-call payloads (potentially sensitive). Bind to `127.0.0.1` or a
private network and put authentication, TLS, and rate limiting at an
API gateway or service mesh in front of it. The only built-in secret
is the optional `-approver-token`, which gates the escalation
approve/deny endpoints.

## Command-classifier rollout and mixed reads

Deploy a binary that supports `command_classify` **before** loading a policy
that uses it. Older binaries cannot load that policy; without `-fail-closed`,
the historical hook error path can allow after reporting a load error. Keep
`-fail-closed` enabled for this rollout, validate the policy with the intended
binary, and retain a rollback pair of compatible binary and policy. A package
version or merged classifier alone does not establish installed-client support.
Do not activate a new hook or policy merely because these source tests pass.

A supported mixed command such as `ls /dir; gh pr view 1` is classified as a
verified read **as a whole**. If all enforcing rules and protected-path checks
allow, `tg hook -dispatch gh_read` can allow that entire call, including the
`ls` segment; it does not preserve a separate client prompt for that segment.
The `command_classify` condition is stricter than this dispatch classification:
it matches these mixed `ls`/`pwd` forms, so an enforced escalation rule using
that condition still prevents dispatch from allowing them.
By contrast, a command containing only supported `ls`/`pwd` segments is proven
unrelated: Claude receives no permission decision and other dialects ask.
These are source-level contracts. Verify the actual client's prompt behavior,
trusted executable resolution and failure handling before any activation.

The [classifier review follow-up](command-classifier-review.md) records the
imported regression tests, historical mutation evidence and remaining replay
and native-client boundaries.

## Flag reference

The full flag list, copied from `tg-proxy -help`:

```
-listen string
    host:port to bind (default ":9090")
-policy-dir string
    directory of YAML policy files to load (default "./policies")
-audit-log string
    path to append the JSONL audit chain (default "./decisions.jsonl")
-default-mode string
    shadow | enforcement (default "enforcement")
-fail-closed
    deny calls when no policies are loaded (default true)
-unknown-tools-deny
    deny any tool_name not in scope.tool_names of some loaded
    enforcement policy (closes the tool-name-spoofing class)
-max-envelope-depth int
    reject /evaluate envelopes whose JSON nests deeper than this
    (DoS defense) (default 32)
-audit-sync-mode string
    audit fsync mode: every | interval | none (default "every")
-audit-sync-every int
    when audit-sync-mode=interval, fsync once every N appends (default 100)
-audit-rotate-bytes int
    rotate a non-empty audit log before the next record would meet or exceed this many bytes
    (0 = never rotate)
-rate-limit-rps float
    per-agent steady-state limit (req/s); 0 disables
-rate-limit-burst float
    per-agent burst capacity used when rate-limit-rps > 0 (default 50)
-rate-limit-key-by string
    envelope field to key the limiter on: agent_id | session_id | org_id
    (default "agent_id")
-velocity-track
    compute a sliding-window monetary velocity (1h/24h sum + count) per key
    and inject it into context.verified.agent_velocity before evaluation —
    closes the amount-fragmentation bypass. Never overwrites a caller-supplied
    agent_velocity block (a real ledger stays authoritative).
-velocity-key-by string
    envelope field to key velocity windows on: agent_id | session_id | org_id
    (default "agent_id")
-tools-yaml string
    path to a tools.yaml function classification registry
-approver-token string
    static bearer token required on POST /escalations/<id>/approve|deny
-approver-token-file string
    read the approver token from this file instead of the command line
    (keeps it out of /proc cmdline); mutually exclusive with -approver-token
-escalation-default-timeout-min int
    default timeout (minutes) for an escalation that doesn't
    specify one (default 15)
-protect-paths string
    comma-separated list of path prefixes; a write-capable tool
    call targeting any of them is denied BEFORE policy evaluation,
    unconditionally — the agent cannot disable this by editing a policy
-protect-self
    automatically protect -policy-dir, the -audit-log path, and the
    running binary's directory; prepended to -protect-paths
-version
    print build version and exit
```

### Self-protection (`-protect-paths` / `-protect-self`)

Any deny rule written inside a policy can be edited away by an agent that
has write access to the policy directory. `-protect-paths` and `-protect-self`
close this gap at the operator-flag level, outside the policy:

```
tg-proxy \
  -policy-dir /etc/tg-proxy/policies \
  -audit-log   /var/lib/tg-proxy/audit/decisions.jsonl \
  -protect-self
```

With `-protect-self`, the proxy automatically protects:

- The `-policy-dir` itself (the agent cannot overwrite its own rules).
- The `-audit-log` path (the agent cannot truncate the audit record).
- The directory containing the running binary (prevents binary replacement).

`-protect-paths P1,P2` accepts additional prefixes (comma-separated).

**Matching semantics**: the same `matchPathPrefix` used by `path_classify`
is applied after `filepath.Clean`, so `..`, `.`, and `//` in a file path
are resolved before matching. The guard fires on writes (tools carrying
`file_path` or `path` parameters, plus shell redirection, `rm`, `tee`,
`sed -i`, `dd of=`, and similar mutating commands). Read-only tools
(`read`, `glob`, `grep`, `ls`, …) are explicitly excluded.

**Read protection is a separate flag, on `tg hook` only.** Excluding read-only
tools from the write list is deliberate: refusing to *modify* a path should not
make it unreadable. The consequence is that an agent blocked from writing a
credential directory can still read it into its context, and the write flag
closes nothing there. `tg hook -protect-read-path PATH` (repeatable, or
`-protect-read-paths P1,P2`) denies a read/search tool whose target is under
the prefix, or a shell command that names it, before policy evaluation, with
the same non-overridable status. Through `tg-proxy` there is no filesystem
surface to protect: a read is just another governed function call, judged by
`read_classify`.

**Shell limitation**: variable expansion and command substitution in
`bash` / `run_command` commands are not resolved; a write target built from
one is denied. A command whose text names a protected path is denied unless every
program in it is in a fixed list of read-only programs such as `cat` and
`grep`, or is `sort` or `uniq` with words that cannot name an output file.
The example README lists the programs and the words. A write is not seen when the command
text does not name the path and the write is not a known form: a program
outside the lists gets the path from a variable other than `HOME`, from the
output of another command, from a file or from its input (`xargs`), reaches
the file through a hard link or through a symbolic link that a program other than `ln` makes in the same command, goes to a directory that the command text does not name (`cd $DIR`) and writes a relative path there, or changes a whole directory above the
path (`find DIR -delete`). A script that a shell runs from a file is not
read. That list is not complete. On macOS and Windows, and where the directory of
a protected path is found to ignore letter case, protected paths are compared
without letter case. The path conditions of a policy compare letters exactly. A path that starts with `~` is checked under the home
directory of the `tg` process. A word that starts with `~+`, `~-` or `~NAME`
counts as the name of a protected path, because the hook does not know its
directory. A word that holds `/proc/NAME/cwd` counts in the same way. So does a word that holds `/dev/fd/N/` or `/proc/NAME/fd/N/` before a file name. A symbolic link that stands before `..` in a path is followed. A word that holds `/proc/NAME/root` counts too. A link is followed when it exists at the time of the check. A command that makes a link to a protected path with `ln`, and also runs a program that is not read-only or writes with a redirection, is denied. A brace list that makes more than 64 words counts as the name of a protected path when one of its words can be the path, and so does the word `nocaseglob`. A relative path is read under the working directory in the call (`cwd` or `workdir`), and after `cd DIR` under `DIR`. For a tool that is in the group `shell` only because its name is not known, the shell rules deny the call only when the command text names a protected path. A command is read under `command` and its aliases, and not under another key such as `input` or `args`. A check that does not end in 8 seconds denies the call. curl and wget also take options from config files: `curl -K FILE`, `$CURL_HOME/.curlrc`, `$XDG_CONFIG_HOME/curlrc`, `~/.curlrc`, `wget --config FILE`, `$WGETRC`, `~/.wgetrc` and `/etc/wgetrc`. The check reads each such file as it is at the time of the check, so an option there such as `output-dir` or `dir_prefix` counts as it does on the command line. A config file that cannot be read, standard input (`-K -`), a file that another word of the same command names (and so can create or change), and a variable that names one and that the command sets with an expansion count as the name of a protected path. A config file that the same command creates without naming it, for example by extracting an archive into the home directory, is read as it was before the command ran. Use `-protect-paths`
for the policy and audit paths; keep `bash` out of the write-capable policy
scope if you need stronger shell containment.

Quotes and escapes are tokenized. A write target that starts with a name the
command never assigns (`cp a.txt "$OUT/dir/x.txt"`, `rm -rf "$D/x"`) is read
three times: with the name empty, as `.`, and with the value the name has in
the environment of `tg hook`. The command is denied when one of these
readings reaches a protected path, or when the text after the name starts with
the last parts of one (`"$X/.claude/settings.json"`). `$HOME` is read as the
home directory. This holds only when the name starts the word and a `/`
follows it, the name appears nowhere else in the command (no assignment,
`read`, `for NAME in`, `${NAME:-...}`), and the command has no `$(`, backquote,
here-document, comment, `eval`, `source`, `read`, `export`, `declare`,
`printf -v` or `set`. Examples of unresolved write targets that are still
denied: `X=/etc rm $X/passwd`, `export X=/etc; rm $X/f`, `(X=/etc; rm $X/f)`,
`rm ${X:-/etc}/f`, `rm $(echo /etc)/f`, `sed -i "s/$OLD/$NEW/" FILE` and
`unset D; rm -rf "$D/x"`. `echo $HOME` remains allowed by this path check.

The reason of a shell protected-path deny names the word and the protected
path it reaches, as in `shell command word "/home/u/.claude/x" is inside
protected path /home/u/.claude`. When no word names a protected path (an
unresolved word, a command larger than the check reads), the reason says that
the check cannot rule one out, quotes what it could not read and lists the
protected paths.

In `tg hook`, `-protect-escalate` (opt-in, default `false`) returns pure
unresolved-word static uncertainty (`ProtectClassUnknown`) as an `ask`
escalation (honoring `-escalate-as`) with a leading `Severity: high.` note
while still evaluating `-protect-read-paths`, `-unknown-tools-deny`, and all
loaded policies and emitting the strictest verdict (`deny > ask > allow`).
Direct protected-path targets, ancestor mutations, matching globs, symlink
hits, `tg` self-modification commands, scanner caps, read-floor hits, and
check timeouts or failures remain non-overridable `deny`. Floor hits are
recorded as synthetic `RuleResult` entries (`core/protect-paths`,
`core/protect-read-paths`) in the hash-chained audit log.

Warning: `ask` and `force_ask` are not blocks in harnesses measured to execute
calls after an escalation reply (for example Codex CLI, or Antigravity CLI
started with `--dangerously-skip-permissions`; see `docs/support-matrix.md`).
Always pass `-escalate-as deny` for such harnesses when using
`-protect-escalate`.

When the guard fires, the proxy returns **HTTP 403** and records a
boundary-deny trace in the audit chain so `tg verify` remains intact.

## Observability

### Health endpoints

| Endpoint | Returns |
|---|---|
| `GET /healthz` | 200 OK if the process is alive |
| `GET /readyz` | 200 OK if policy requirements are met and the audit writer has not been poisoned |
| `GET /policies` | JSON snapshot of loaded policy IDs (debugging) |
| `GET /escalations` | JSON snapshot of pending+resolved escalations |

### Metrics

`GET /metrics` returns Prometheus-format counters and gauges:

```
tg_proxy_uptime_seconds            65
tg_proxy_policies_loaded           4
tg_proxy_policy_reloads_total      2
tg_proxy_evaluations_total         12451
tg_proxy_evaluations_allowed_total 9120
tg_proxy_evaluations_denied_total  2401
tg_proxy_evaluations_escalated_total 612
tg_proxy_evaluations_flagged_total 318
tg_proxy_evaluations_fail_closed_total 0
tg_proxy_audit_append_failures_total 0
tg_proxy_audit_current_bytes       16384231
tg_proxy_audit_appends_total       12453
tg_proxy_regex_cache_size          7
tg_proxy_rate_limit_keys           312
```

The audit counters are read under the audit mutex so
`/metrics` does not race with append.

### Logs

Every `/evaluate` writes an access-log line:

```
2026/06/08 14:03:08 POST /evaluate → 200 in 145us
```

Errors (audit append failures, classifier timeouts, ollama
unreachable) log to stderr and increment the corresponding
`*_failures_total` counter.

## Policy lifecycle

### Authoring

1. Write the policy YAML.
2. `tg lint -policy <file>` - fix any error-severity findings.
3. `tg evaluate -policy <file> -call <envelope.json>` - sanity
   check against representative tool calls.
4. Stage in shadow mode (`mode: shadow` in YAML) for a week and
   read the near-miss column on each trace to verify the policy
   behaves as intended.
5. Promote to enforcement (`mode: enforcement`).

Policy mode is authoritative for that policy's contribution. This makes step 4
safe under the proxy's default call-site mode:

| Policy YAML | Call-site mode | Matching deny/escalate |
|---|---|---|
| `shadow` | `shadow` | observed as `allowed_shadow` |
| `shadow` | `enforcement` | observed as `allowed_shadow` |
| `enforcement` | `shadow` | enforced |
| `enforcement` | `enforcement` | enforced |

With multiple policies, enforcement-policy effects are resolved separately and
still apply. A shadow policy can never cancel an enforcement policy's gate.

### Deploying

Drop the new file into `-policy-dir` and either restart the proxy
or send `kill -HUP $(pidof tg-proxy)` / `POST /reload`. Validation
runs on every load; if any file fails, the OLD policy set stays
live. There is no half-load state.

### Retiring a policy

Set `status: archived` and reload. Archived policies are skipped at
evaluation (only `approved` policies are evaluated), but the file
stays in place so the policy history remains reviewable in version
control. Delete the file once you've confirmed nothing references
it.

## Backup and recovery

### Audit chain

The audit log is the legal record. Treat it like any other
append-only ledger:

- **Storage** - on a filesystem with atomic writes
  (ext4, xfs, zfs, btrfs all fine). The proxy uses `O_APPEND`
  which is atomic at the page level.
- **Rotation** - `-audit-rotate-bytes` rotates the active file
  before the next trace would make a non-empty active file meet or exceed the
  cap. A single record larger than the cap remains intact and rotates before
  the following append. Rotated files are named
  `<auditPath>.1`, `<auditPath>.2`, ... `tg verify` reads the
  rotation set in order. Rotation durably flushes the rename and replacement
  active-file metadata before completing. If that barrier fails after the
  on-disk topology changes, the writer is poisoned and `/readyz` remains 503
  until an operator preserves, repairs, and verifies the complete set before
  restarting. Retain the complete set: its oldest record must be the genesis
  record with an empty `previous_trace_hash`. A detached suffix is rejected
  unless a future trusted-anchor protocol explicitly validates its predecessor.
- **Off-host backup** - `cron` an rsync to a separate host every
  hour. The hash chain links across rotations, so `tg verify` on
  the backup is the same operation as on the live host.
- **Verification cadence** - `tg verify` once a day at minimum. If
  it returns `intact: false` with `exit 5`, you have an
  on-disk-tamper or a corrupted write. Stop the proxy (`tg-proxy`
  refuses to start with a tampered tail anyway) and triage.
- **Tail deletion** - the chain alone cannot show that the newest
  records were deleted: the shorter file is still a valid chain. Save
  `tail_hash` from each run off the host, and pass the saved value to
  the next run as `tg verify -expect-hash <hash>`. If that hash is no
  longer in the log, the report is `intact: false` and the exit code is 5.
- **External pipelines** - use `tg export -file <audit-path> --format
  jsonl` to stream an integrity-checked snapshot, including rotated
  siblings, into a standard JSONL consumer. Time, policy, and action
  filters are documented in [Exporting audit records](audit-export.md).

### Disaster recovery

If the audit log is destroyed or corrupted past the tail:

1. Stop `tg-proxy` (it refuses to start without a verifiable tail).
2. Restore the most recent verified backup.
3. Start `tg-proxy` - it resumes the chain from the restored tail.
4. The gap between the restored tail and the destroyed live tail is
   PERMANENTLY lost from the audit record. There is no way to
   reconstruct decisions made between the restore point and the
   crash.

This is the standard append-only-ledger recovery semantic: gaps are
gaps. The system is fail-safe (decisions made after the gap are
hashed and chained correctly), not fail-recoverable.

## Upgrade path

Tool Guard follows semver and is still pre-1.0. Version 0.8.1 does not
change Tool Guard's behavior from 0.8.0. Its binaries and container image
are built with Go 1.26.9, which patches nine reachable
standard-library vulnerabilities. Go users should upgrade to `v0.8.1` so that `go get` and
`git checkout` resolve to the same commit.

Version 0.8.0 contains
explicitly documented mode-precedence, policy-identity, Go API, and
audit-format migrations. For the Go API change, replace direct reads or writes
of the removed mutable `engine.LLMClassifyHook` variable with
`engine.GetLLMClassifyHook()` or `engine.SetLLMClassifyHook()`; the synchronized
accessors preserve the hook signature and avoid races with concurrent
evaluation. For the audit migration, new writers stamp
`CanonicalTraceVersion = v2` so the raw decision and applied-action provenance
are both bound by the canonical hash. V2 also binds `engine_version`, a
deterministic `policy_set_hash`, and `schema_version`. The policy digest is
computed from strictly decoded, defaulted policy objects; YAML comments,
whitespace, filenames, and file order do not change it. Canonical v1 remains
byte-identical;
records written before the on-record `_canonical_v` marker are interpreted by
the v1 encoder, and the 0.8 verifier accepts mixed v1/v2 chains.

Canonical versions are monotonic within a chain: v1 to v2 is accepted, while
v2 to v1 is rejected. A 0.7 verifier cannot read a v2 record, so a 0.7 proxy
cannot resume a chain whose tail is v2. The 0.7 hook does not verify the tail
before writing and can physically append a markerless v1 record after v2; the
0.8 verifier rejects that downgrade, so the append does not constitute valid
resumption. This intentionally supersedes the 0.7 documentation that described
a future v2 writer as opt-in. Defaulting to v1 would either omit the
applied-action attribution or record it outside the integrity commitment,
which is not a safe default.

The 0.8 verifier also requires the first record across the complete active
file and rotation set to have an empty `previous_trace_hash`. This detects
prefix truncation instead of treating the surviving suffix as a new intact
chain. Keep every rotated sibling when moving or restoring a chain; 0.8 has no
trusted-anchor option for intentionally verifying a detached suffix.

Before the first 0.8 writer appends to an existing chain:

1. Quiesce every writer that shares the chain and back up the complete active
   file plus its rotated siblings.
2. Verify the backup with the existing 0.7 `tg verify` binary, then verify the
   same bytes with the 0.8 binary. Both checks must pass before proceeding.
3. Deploy the 0.8 verifier to every audit consumer, then upgrade every writer
   for that chain as one coordinated change. Do not run mixed 0.7/0.8 writers.
4. Resume traffic. The first new record is v2 and links to the existing v1
   tail; subsequent `tg verify` runs must use 0.8 or newer.

0.9 writers stamp canonical v3: v2 plus the `llm_classify` judge records
(`judge_evaluations`, see [audit-export.md](audit-export.md#policy-judge-records-llm_classify))
and the nine fields v1 and v2 left outside the hash (`parameters_redacted`,
`context_snapshot`, `escalation_id`, `escalated_at`, `resolved_at`,
`resolution`, `agent_tokens_in`, `agent_tokens_out`, `agent_llm_cost_usd`).
The same rule applies one step up: v2 to v3 is accepted, v3 to v2 is
rejected, and a 0.8 verifier cannot read a v3 record. Deploy the 0.9
verifier to every audit consumer before the first 0.9 writer appends, and do
not run 0.8 and 0.9 writers against one chain.

What a mixed fleet does, measured with the 0.8.1 binary and this build on one
log:

- A 0.9 writer appends v3 records after 0.8.1 v2 records, and the 0.9
  `tg verify` passes the whole file.
- The 0.8.1 `tg verify` fails that file at the first v3 record with
  `canonical encode: unsupported canonical trace version "v3"` and exits 5.
- A 0.8.1 `tg hook` that runs after a v3 record exists verifies the tail,
  fails, and writes no record: it prints `audit append failed`, and the
  decision it returns is unchanged. Every call that hook handles is missing
  from the log until it is upgraded. Rolling a writer back to 0.8 therefore
  needs a new log file, with the v3 file kept as evidence.

Logs written by an unreleased 0.9.0 build before the nine fields were added
to v3 do not verify with this build: the first record fails with
`does not match canonical recomputation`. Verify such a file with the binary
that wrote it, keep it as evidence, and start a new log before you install
this build. A `tg hook` with `-dispatch` denies every call while its log
fails verification, because it cannot write the audit record.

After a v2 record exists, do not roll a writer back to 0.7 against that log. An
emergency downgrade requires either restoring the verified v1-only backup or
starting a clearly documented new chain while preserving the v2 files as
evidence; never truncate the original chain to make an old binary start.

To upgrade:

1. Install the new binaries. For a release install, `tg upgrade` replaces
   `tg`, and `tg-proxy` in the same directory, after it checks the archive
   against `checksums.txt` and verifies its Sigstore build provenance; run
   `tg upgrade -check` first to see which version it would install. For a
   source checkout, run `git pull && make build`. After `tg upgrade`, run
   `tg protect claude -apply` again if you installed the hook with
   `tg protect` ([protect.md](protect.md)). On Windows, if `tg.exe` is
   missing after an interrupted `tg upgrade` and `tg.exe.old` is in the
   same directory, rename `tg.exe.old` back to `tg.exe`.
2. **Lint every policy file the new binaries will load** (`tg lint` on
   each file in every `-policy-dir`/`-policy` path) — *before* stopping
   the old proxy. As of 0.7.0 the loader is strict: an unknown or
   misspelled field, a removed field (`deep_evaluation`), or a second
   YAML document in any one file is a load error that fails the whole
   policy set. `tg-proxy` refuses to start on a failed load. `tg hook`
   enforces no policy when the load fails: since 0.9.0 it then denies
   calls in the groups `shell`, `filesystem_writes` and `network_egress`
   and allows the rest, such as reads; with `-fail-open` it allows every
   call. Fix every lint error first.
3. Stop the old proxy.
4. Start the new proxy. It resumes the chain from the same tail.

After the first post-upgrade decision, inspect that record in isolation: its
`engine_version` identifies the binary, `policy_set_hash` identifies the
normalized set used for evaluation, and `schema_version` is `v3`. Removing or
changing any of these values makes `tg verify` fail at that record.

Migration steps for 0.6.0 → 0.7.0: remove any `deep_evaluation` block
(move semantic checks to a rule with an `llm_classify` condition), split
multi-document files into one file per policy, correct every
unknown-field error `tg lint` reports, and optionally declare
`schema_version: 1` (files that omit it load as version 1). Within a
schema version, minor releases may add new condition forms (e.g.
`llm_classify` shipped in 0.1.x) and existing policies continue to
load.

## Common operational issues

| Symptom | Likely cause | Action |
|---|---|---|
| Proxy refuses to start, "audit-log tail integrity check failed" | Audit log was tampered or corrupted | Run `tg verify` to locate the failure line; restore from backup; start with `-audit-log` pointing at the restored file |
| `/readyz` returns 503 and reports a poisoned audit writer | An audit append failed and the proxy could not durably prove rollback to the pre-write boundary, or rotation changed the on-disk topology without completing its metadata barrier | Stop the proxy; preserve the log and complete rotation set for incident review; repair or restore the uncertain state; run `tg verify`; restart only after verification succeeds |
| Proxy returns 503 on every `/evaluate` | `-fail-closed=true` and no policies loaded | Check `-policy-dir` exists and contains a valid `*.yaml` |
| Every `llm_classify` rule times out | Ollama unreachable; check `-ollama_url` in policy or that Ollama is running on the configured endpoint | `curl http://localhost:11434/api/tags` |
| Every `backend: systemone` rule fires with `system one HTTP 401` | `TYPESAFE_API_KEY` is missing or wrong in the environment of the process that evaluates policies | Check the environment of `tg-proxy` or `tg`; the key is read from the environment, never from the policy |
| `backend: systemone` rules fire with `TYPESAFE_BASE_URL: ...` | The base URL is invalid, or uses plain `http` for a host other than `localhost`, `127.0.0.0/8` or `::1` | Use `https`, or a loopback address for a local endpoint |
| Latency suddenly 10x worse | Cold-start of a freshly-pulled Ollama model | First call after model swap is ~5-20s; subsequent calls are ~600ms |
| Escalation poll returns 404 | The proxy restarted (in-memory store) or the entry expired | Restart agent; the agent's next call will re-evaluate |
| Rate limit fires on the wrong agent | Multiple agents share the same `agent_id` | Make the agent_id unique per logical agent identity |

For anything not on this list, file an issue with the audit log
line and the proxy stderr output.
