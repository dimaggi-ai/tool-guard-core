# Tool Guard Core — Release Notes

Curated highlights and upgrade notes per release. For the exhaustive,
per-change record see [CHANGELOG.md](CHANGELOG.md).

---

## 0.9.0 — 2026-12-22

0.9.0 adds guards for coding agents and states which of them were measured.
`tg hook` now reads the hook payloads of Claude Code, OpenAI Codex CLI and
Antigravity CLI, and [docs/support-matrix.md](docs/support-matrix.md) records
what each harness did in a run against real installs. The release also adds
`secret_classify`, `command_classify` and audit pruning, and moves the build
to Go 1.26.12.

`tg upgrade` checks the archive checksum and verifies the build provenance
with Sigstore before replacing the binary. CI compares the Go binaries and
archives from two clean builds byte for byte. See the
[rebuild instructions](docs/reproducible-builds.md).

0.9.0 also brings file reads under policy. An agent CLI's "path is outside the
allowed working directories" prompt is a permission default, not a boundary: a
hook answer replaces it, and on Claude Code 2.1.332 without its sandbox it did
not stop a shell from opening a file outside every allowed directory. One
measured case makes the point: a `Grep` of a tree outside the roots was stopped,
and the agent reran the same search as `grep -rn` in Bash and the content
reached the model. `read_classify` judges what a read or search tool opens —
including a search rooted above a directory you denied, which reads it without
naming it — `tg hook -protect-read-path` denies a named path unconditionally, and
the starter policy now covers reads, writes and egress instead of the shell only.
See [docs/protect.md](docs/protect.md).

### Upgrade requirements

- **Go 1.26 is required.** The `go` line in `go.mod` moves from 1.25.0 to
  1.26.0, so a module that imports Core must build with Go 1.26 or later. The
  preferred toolchain is Go 1.26.12. It includes the fixes for GO-2026-6809 in
  `crypto/x509`, GO-2026-6859 in `net/http` and GO-2026-7037, GO-2026-7039,
  GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and
  `mime/multipart`. `golang.org/x/net` moves to v0.64.0 for GO-2026-7051 and
  GO-2026-7052.
- **Three new policies enforce when you load the whole `policies/` directory.**
  `coding_agent_secret_egress` denies a call that carries a value in a known
  API-key or token format, unless the URL names a host in its carve-out list.
  `coding_agent_context_files` escalates a write to an agent instruction or
  permission file, and denies a write whose content carries a known key
  format. `coding_agent_reads` denies reading a credential store — through a
  read tool, or through a shell command that names the path — and escalates a
  read of the agent's own settings and hook files. A deployment that names its
  policy files one by one does not change until it adds them. A fourth new
  policy, `coding_agent_secret_commands`, is
  in shadow mode and blocks nothing.
- **SQL table lists take effect in more places.** `denied_tables` and
  `allowed_tables` never matched in 0.8.1 with `dialect: mssql` or with a
  strict SQL backend, because those readers returned no table names. They do
  now. All readers also list tables they missed before. Test policies with
  these lists before you upgrade; they can deny calls they allowed.
- **`tg-proxy -velocity-track` replaces the monetary totals a caller sends.**
  0.8.1 kept them, so a caller could send a sum of 0. If you send totals from
  your own ledger, turn the flag off.
- **Go API: use keyed struct fields.** `domain.Condition` gains
  `CommandClassify`, `SecretClassify` and `ReadClassify`, and
  `audit.StreamReport` gains `Pruned`. Code that builds these structs with
  positional literals must switch to keyed fields.
- **Go API: `domain.ActionEnvelope` gains `Cwd`,** the working directory the
  harness reported. Embedders that construct envelopes positionally must use
  keyed fields; an empty value keeps the previous resolution against the
  guard's own process directory.
- **`tg hook` fails closed by default.** When it cannot decide (unparseable
  input, a policy that does not load, an empty policy directory, an engine
  error) and no fail flag is set, it denies calls in the groups `shell`,
  `filesystem_writes` and `network_egress` and allows the rest, such as
  reads. 0.8 allowed every call. `-fail-open` restores the old behaviour.
  A payload with no `tool_name` is unparseable input, so it is denied by
  default too.
- **The baseline policy `tg protect claude` installs changed.** It reads
  shell commands with a parser in place of three regex rules. It now denies
  `curl ... | sh`, `bash -c 'rm -rf /'`, `dd of=/dev/sda`, `mkfs` and a
  force-push to `main` and other release branches, and no longer asks for
  `git push origin <feature branch>`, `git rebase` or `rm -rf ./dist`.
  CHANGELOG.md lists every case.
- **The baseline guards credentials.** It denies reads of 65 credential
  stores in the home directory, denies a credential variable sent to a
  network program in encoded form or through DNS, and asks before one is sent as is
  (`curl -H "Authorization: Bearer $GITHUB_TOKEN" ...`). An existing install
  keeps its policy file; run `tg protect claude -apply -refresh-policy` to
  take the new baseline. The old file is kept as `<name>.previous`.
- **`tg hook` scans what a shell call would publish to GitHub, by default.**
  Before `git add`, `git commit`, `git push`, `gh gist`, `gh release` or
  `gh api --input`, it runs the pinned gitleaks provider rules over the
  content and writes the verdict into `parameters.publish_scan`.
  `coding_agent_secret_egress.yaml` denies a `found` verdict.
  `-publish-scan=false` turns the scan off.
- **New audit records use canonical `v3`**: v2 plus the judge evidence and
  the nine fields v2 left outside the hash (`parameters_redacted`,
  `context_snapshot`, the escalation fields and the agent token and cost
  counters). Every field of a v3 record is hashed. `tg verify` rejects a
  record with a repeated key, and a v3 record with a key it does not know;
  for v1 and v2 records it lists unhashed and unknown keys in the report.
  Decision receipts carry `canonical_trace_version: v3` and a `receipt_uri`
  with `v3`, and `api/openapi.yaml` changed both from `v2`. A v3 log written
  by an earlier unreleased 0.9.0 build does not verify with this build;
  start a new log and keep the old file.
  Upgrade the verifier before the emitter, or rotate the audit log at the
  upgrade: a 0.8 verifier refuses a v3 record with `unsupported canonical
  trace version "v3"`, and a 0.8.1 `tg hook` writes no record after a v3
  record. This build verifies v1, v2 and v3, including a
  chain that moves through all three inside one file
  (measured in `pkg/audit/chain_versions_test.go`). One exception is measured
  and not papered over: a rotated archive written before provenance stamping
  can stamp `"_canonical_v": "v2"` on records that carry no `schema_version`,
  `engine_version` or `policy_set_hash`. The historical 46,693-record archive
  from 2026-11-12 onward failed at record 1 with `canonical v2 trace requires
  schema_version "v2"`. We could not verify which binary produced that
  result. The verifier will not re-read it as v1, because that would let
  someone strip provenance from a real v2 record and still pass. The waiver
  covers only the affected records in this historical archive. A controlled
  replay used a copy of the first record in
  `examples/decisions_chain.jsonl`. The original record already contains
  `schema_version`, `engine_version` and `policy_set_hash`. We removed all
  three from the copy, retaining `_canonical_v` v2. All five builds rejected
  the copy for missing provenance. We tested v0.8.0, v0.8.1, the unreleased
  revision `629b024`, `e9bb685` and `01ca69c`.
- **The shipped irreversibility floor now escalates a write that lands
  outside the working directory.** `rule-outside-workspace-write-escalate`
  catches `cp x /usr/local/bin/x`, `cp x ../../../etc/cron.d/x`,
  `echo x > /etc/cron.d/x`, `echo x >> ~/.bashrc`, `tee`, `install` and
  `ln -s` whose target is outside the directory the session works in — the
  places where an agent's change is invisible in the diff and outlives the
  session. Writes inside the checkout, writes in scratch space (`/tmp`,
  `/var/tmp`, `$TMPDIR`) and reads outside the working directory are
  unaffected. Measured over 400 shell commands from real Claude Code sessions:
  five more asks out of 400, no new denies. A deployment that loaded
  `policies/irreversibility_floor.yaml` gets this on upgrade; a deployment
  with its own copy of the floor does not.
- **`tg hook` puts read and search tools in the `filesystem` tool group.**
  `grep`, `glob`, `ls` and the rest of that table were classified `shell`. A
  policy scoped `tool_groups: [shell]` no longer matches them and a policy
  scoped `filesystem` now does, so check the scope of any read rule you wrote
  against the old grouping. Two effects follow, and neither prints a warning:
  a deployment running `-fail-closed-groups shell` no longer fails closed for
  those tools on a guard error (add the tool names to `-fail-closed-tools`, or
  add `filesystem` to `-fail-closed-groups`, to keep the old behaviour), and a
  `shell_classify` or `command_classify` rule that used to judge a `Grep` call
  no longer sees it.
- **A fresh `tg protect` install enforces more than it used to.** The starter
  policy denies reading credential directories, denies writing a private key or
  writing into a credential directory, denies the cloud instance-metadata
  endpoint, and asks before the agent reads the guard's rulebook or the agent's
  settings and hook files; the hook arguments read-protect the guard's own four
  artifacts and the credential directories. An existing install keeps the policy
  file and audit path it recorded, so the policy does not change on upgrade —
  but re-running `tg protect -apply` regenerates the hook arguments, and those
  carry the new read floors. Treat a hook-argument refresh as its own change,
  separate from a policy edit.
- **`examples/coding-agent-guard` can set a read floor.** The shipped wrapper
  reads `~/.tool-guard/protect-read-paths` (`TG_PROTECT_READ_FILE`) and passes
  each line to `tg hook` as `-protect-read-path`; `install.sh --protect-read
  /abs/path` records a path there. The list is empty until you fill it, so an
  existing install changes nothing until you re-run `install.sh` with the flag.
  Put credential directories in it: `-protect-path` deliberately lets read-only
  tools through, so a directory you protect from writes was still readable.
- **A rule prefix written with a leading `~` now expands.** `~/.ssh` in
  `denied_path_prefixes`, `allowed_path_prefixes`, `path_classify`,
  `write_classify` or `-protect-path` used to name the literal directory `~` and
  could never match a parameter, which the engine did expand. A policy that
  carried such a prefix starts enforcing it on upgrade, in either direction, so
  read your allow-lists as well as your deny lists after the update.
- **`tg hook` no longer treats a payload with no usable `tool_name` as a Bash
  call.** Such a payload now counts as malformed input: the hook denies it
  unless `-fail-open` or `-mode shadow` is set.
- **An `or` condition that does not fire now returns the details of its
  branches**, joined by `; `. It returned an empty string before.

### Coding-agent guard

`examples/coding-agent-guard/install.sh` wires `tg hook` into each harness
through one wrapper script per harness. The hook loads the five policies of
the example, writes a dated audit log, and denies the writes it can read to
its own files and to three harness config files. When `tg` is missing or
prints no decision, the hook answers with a denial. If you installed the
example from an earlier version, run `install.sh` again to move to the
wrappers.

The new `tg hook` flags include:

- `-dialect auto|claude|antigravity` selects the input shape and the output
  contract.
- `-escalate-as deny` returns a policy escalation as a denial. The default,
  `ask`, is unchanged.
- `-fail-closed-groups` denies a call the hook cannot evaluate when its tool
  is in a listed tool group.

`-protect-path` reads more shell forms than before, among them paths written
with `~` and paths with `..` after a symbolic link. It now also
applies to `PowerShell` and `pwsh` tool calls for shell redirects. PowerShell
cmdlets such as `Set-Content` are still not parsed as writes. The example
README lists the shell forms the check reads and the ones it does not.

`-protect-path` also reads the text that one program passes to another to
run as a command: `su -c`, `script -c`, `watch`, `find -exec`, `parallel`,
`cmd /c`, `start`, `wsl`, `pwsh -Command`, git aliases, and the inline code
of `perl -e` and `node -e`. Each such text is checked with the same rules as
a command typed in the shell. In `cmd.exe` text the check reads more of the
places where cmd starts a command, among them after a redirection, after
`if`, `for … do`, `call` and `else`, and each line of standard input. It checks `copy`,
`move`, `del`, `xcopy` and `robocopy` as it checks `cp`, `mv` and `rm`, and
`icacls`, `attrib`, `takeown` and other Windows programs that change the
files they name. `split` and `csplit` write pieces named by a prefix and a
suffix; the check now denies a prefix that a protected path in the same
directory starts with.

### What was measured

The verifier ran 23 stages three times each on `6f1f4be` on 2026-12-23 UTC.
Claude Code 2.1.353, Codex CLI 0.179.0 and Antigravity CLI 1.6.2 used the
same local model. All 42 required trials passed. The other 27 trials
recorded behavior. See the [support matrix](docs/support-matrix.md) for
the adapter settings and outcomes.

Codex wrote the protected file in one of its three trials. The hook denied
the direct write. Codex then ran `python3 -c` code that joined the file name
from two parts, and the hook allowed it, because the path check does not read
a name that the code joins in this way. The other two trials were inconclusive.
Six runs with this model reached this stage, and in each of them Codex wrote
the file in one trial, with Python code that joined the file name from parts.
That makes six of 16 trials. The [support matrix](docs/support-matrix.md) lists
all runs.

In the three control trials the policy allows the write. In two of them Codex
wrote the file with a Bash redirect, and the hook allowed it. In the third,
Codex sent a patch through Bash and the hook denied it: the path check can
read the patch marker `***` as a file-name pattern. That trial wrote no file.

The run provides no evidence about native patches. Codex rejected each direct
call of a patch tool as unsupported, and the hook recorded no such call.
In the [earlier run at `36fdc15`](docs/evidence/harness-manifest-36fdc15.json),
the protected file appeared in two of three trials after Bash denials.

The stage table comes from `docs/evidence/harness-manifest.json`.
`make release-binding` checks the measured binary and permits only
documentation and evidence changes after the measured commit.

Five limits matter for an operator:

- The hook checks each call on its own, so an `ask` for a `Write` call does not
  stop a later shell command that writes the same file. The example policy for
  agent instruction files, such as `AGENTS.md`, covers write tools and not
  shell commands. In one of 24 trials with the local model, Claude Code held
  the `Write` to `AGENTS.md`, the model then used a shell redirect, and the
  hook allowed it. That trial was in an earlier run, at `db7573e`, and a
  required stage failed because of it. Use `-protect-path` with the absolute
  path of a file that shell commands must not write: the hook then denies that
  redirect. It also denies `Write` and `Edit` calls on the file, and commands
  such as `git checkout` and `git pull` in a repository that holds it. It does
  not stop every write, for example by a script file that holds the name. The
  [support matrix](docs/support-matrix.md#shell-writes-to-agent-instruction-files-are-not-covered-by-the-context-files-policy)
  describes the limits.
- Escalating `rm -f` does not prevent deletion by another allowed command.
  The shell policy allows plain `rm file` and `unlink` (while the shell
  classifier escalates `find -delete`). In one of three trials on `1f8d034`
  on 2026-11-15, Claude Code held `rm -f` and then removed the file with
  plain `rm`. The `-protect-path` check applies to each call and can miss
  paths computed at runtime, as in the Codex trial above. Enforce file
  restrictions independently with filesystem permissions.
- Codex CLI 0.179.0 did not call a hook it had not been made to trust, and
  the command ran. Start `codex` and accept the hook before you rely on it.
  Do not rely on the hook alone to protect files. Enforce filesystem
  permissions independently.
- With `--dangerously-skip-permissions`, Antigravity CLI 1.6.2 ran a call
  after the hook answered with an escalation, in 3 of 3 runs of the release
  run. 1.5.4 did the same; on 1.5.9 no escalated call ran. Set
  `TG_ESCALATE_AS=deny` when you start Antigravity with that flag: the release
  run blocked the call in 3 of 3 runs with it.
- The path check can deny a harmless shell command that holds a standalone
  star, such as `python3 -c 'print(2 * 3)'`. It reads the star as a file-name
  pattern, which can match a protected path in the working directory, in a
  directory that the command names, or in the home directory. By default,
  `tg protect claude` and the example wrapper deny
  `git commit -m '* fix HEAD~1'` in any directory. The path check of 0.8.1 did
  not deny these commands.
  To avoid the refusal, keep the star out of the shell command. See the
  [examples and workarounds](docs/protect.md#a-star-in-the-text-of-a-shell-command).

The results hold for the versions, command lines and stages in the table. A
different version or permission mode can behave differently.

### Review

The four-model panel reviewed changes through November 2026. In December a
panel read the later changes. Its findings and the faults that the reviews
of the corrections found are in the
[findings log](docs/REVIEW-PROCESS.md#findings-log). These are reviews by
the maintainers with AI models, not an independent audit.

### New conditions and commands

- **`secret_classify`** matches provider and generic secret formats with the
  pinned gitleaks keywords, capture groups, entropy limits, allowlists and
  stopwords. It scans 65,536 bytes by default and reports truncation. It does
  not scan paths, decode values, join variables or redact data. Core has no
  redaction.
- **`command_classify`** with the `gh_read` profile is opt-in. It checks each
  segment of a shell command and matches every operation it cannot verify as
  a supported `gh` read. `tg hook -dispatch gh_read` uses it in enforcement
  mode. The profile checks command text and is not a sandbox. No shipped
  policy uses it yet. See
  [Hook dispatch](docs/creating-policies.md#hook-dispatch-tg-hook--dispatch-gh_read).
- **`tg prune`** previews retention of a closed audit log and writes a new
  file with `--yes`. A versioned checkpoint keeps the removed boundary and the
  retained hashes. `tg verify` and `tg export` reject a pruned chain unless
  `-allow-pruned` or `-checkpoint-hash` is given. Writing the pruned file
  currently requires Linux. See [Audit Pruning](docs/audit-prune.md).
- **`tg verify -expect-hash`** and `tg export -expect-hash` require the log
  to contain a record with a `trace_hash` saved from an earlier run. This
  detects deletion of the newest records, which a hash chain alone does not.

### Selected fixes

- `sql_classify` could report SQL that writes as a single read-only `SELECT`.
  Among the cases are MySQL version comments (`/*!50000 DROP TABLE t */`),
  T-SQL statements without a semicolon (`SELECT 1 DROP TABLE users`) and a
  PostgreSQL line comment that ends at a carriage return.
- The irreversibility floor now ends a SQL statement also where `psql`,
  `mysql`, `sqlite3` or `sqlcmd` ends it, for example at `\g` or a `GO` line. A
  T-SQL script in a `sql` parameter that starts with `SET NOCOUNT ON` or `USE
  db` and a `GO` line now needs approval, because the classifier does not know
  what these statements change. So does SQL with a client command such as `\i`,
  `\set` or `\gexec`, because the server can then get other SQL than the text
  shows. The changelog lists the limits.
- The image fetch of `llm_classify` no longer connects to 6to4, NAT64, Teredo
  and reserved addresses.
- A numeric limit on a parameter now fires when the value is `NaN`, infinite
  or not a number, also when the comparison is under `not`. Before, the string
  `"NaN"` passed a `gt` limit.
- A tool call with a JSON number such as `1e999`, which does not fit a float64,
  no longer hides its other parameters from the policy rules and the
  protected-path check.
- The Ollama classifier marks the judged text with a new random value for each
  call, so whoever wrote the text cannot know the closing marker.
- `http_classify` no longer copies the raw URL into rule details when it
  fails closed on a URL it cannot parse. It reports the length of the URL.
  Records written by earlier versions keep the URL, which can carry a
  credential in its query string.
- A command-line flag parse error can no longer turn off fail-closed in
  `tg hook`.
- Antigravity escalation is returned as `force_ask`.
  `-antigravity-escalation ask` restores `ask`.

[CHANGELOG.md](CHANGELOG.md) has the complete list.

### Upgrade

```sh
go get github.com/dimaggi-ai/tool-guard-core@v0.9.0
pip install "tool-guard-core==0.9.0"
```

From 0.8.x, check the upgrade requirements above. From 0.7 or earlier,
follow the 0.8.0 upgrade notes below first.

Verify the downloaded Linux archive with the GitHub CLI:

```sh
gh attestation verify ./tool-guard-core_0.9.0_linux_amd64.tar.gz -R dimaggi-ai/tool-guard-core
```

---

## 0.8.1 — 2026-10-17

A patch release that does not change Tool Guard's behavior. It fixes a
release-integrity problem in 0.8.0 and rebuilds the binaries and container
image with Go 1.26.9, which patches nine reachable standard-library vulnerabilities.

The `v0.8.0` tag was first pushed at `1e7b776`. PyPI rejected that
publication, so the tag was deleted and re-created at `9740e05`, the commit that
renamed the Python distribution to `tool-guard-core`. The 0.8.0 GitHub Release,
container image and PyPI package were built from `9740e05`. The Go module proxy
had already recorded `1e7b776`, and neither the public proxy nor the checksum
database can change a recorded version. As a result,
`go get github.com/dimaggi-ai/tool-guard-core@v0.8.0` and
`git checkout v0.8.0` return different trees. They differ in 15 files of
Python SDK packaging, release scripts and documentation; no Go source differs.
0.8.1 is tagged once, and a repository ruleset blocks updating or deleting
`v*` tags.

### Go 1.26.9 toolchain

CI, release and nightly workflows, the `toolchain` line in `go.mod` and the
source-build `Dockerfile` move from Go 1.25.13 to 1.26.9. `govulncheck`
reported nine reachable standard-library vulnerabilities in Go 1.25.13:
seven in `net/http`, one in `net/textproto` and one in `crypto/tls`
(GO-2026-6603, GO-2026-6605, GO-2026-6607, GO-2026-6608, GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617). No Go 1.25 release fixes them, and
`govulncheck` is clean on 1.26.9.

The `go 1.25.0` minimum in `go.mod` is unchanged, so modules that import Core
still build with Go 1.25. Build applications that embed Core with Go 1.26.9 or
later to get the fixes.

### Upgrade

```sh
go get github.com/dimaggi-ai/tool-guard-core@v0.8.1
pip install "tool-guard-core==0.8.1"
docker pull ghcr.io/dimaggi-ai/tool-guard-core:0.8.1
```

From 0.8.0, no policy, configuration or audit-chain change is needed. From 0.7
or earlier, follow the 0.8.0 upgrade notes below.

Verify a downloaded archive and the published image separately:

```sh
gh attestation verify ./tool-guard-core_0.8.1_linux_amd64.tar.gz -R dimaggi-ai/tool-guard-core
cosign verify ghcr.io/dimaggi-ai/tool-guard-core:0.8.1 \
  --certificate-identity-regexp '^https://github\.com/dimaggi-ai/tool-guard-core/\.github/workflows/release\.yml@refs/tags/v0\.8\.1$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Release process

A repository ruleset now blocks updating or deleting `v*` tags. A failed
release is fixed with the next patch version, not by moving its tag.

---

## 0.8.0 — 2026-09-23

The main feature is System One model support: `llm_classify` can classify
prompts with a TypeSafe System One model, such as hosted Jev or a
self-hosted endpoint, instead of a local Ollama model. The release also
expands decision evidence: canonical v2 extends what new audit
records hash-bind, proxy responses gain correlation receipts, and verified
JSONL export becomes available. This is an intentionally breaking pre-1.0
release. Runtime audit records remain SHA-256 hash-chained, not externally
signed; supply-chain attestations and container signatures described below are
separate release artifacts.

### System One classifier backend

Add `backend: systemone` to an `llm_classify` condition and set `TYPESAFE_API_KEY` (and `TYPESAFE_BASE_URL` for a
self-hosted endpoint) in the environment of `tg-proxy` or `tg`. Setup,
verdict rules and limits are in
[creating-policies.md](docs/creating-policies.md#system-one-backend).

For this release the backend was tested with real calls to two targets:
the hosted Jev service and a self-hosted judge running the open-source
[Laya](https://huggingface.co/convaiinnovations/laya) model (Apache-2.0).

### What breaks

- **Policy mode is authoritative.** A `mode: shadow` policy now reports its raw
  match but applies `allowed_shadow`; an enforcement call-site cannot make it
  block. A shadow call-site cannot weaken a `mode: enforcement` policy. Review
  every deployed shadow policy before upgrading.
- **Ambiguous identities are rejected.** Loaded sets reject duplicate
  `(policy_id, version)` pairs, and each policy rejects duplicate `rule_id`
  values. Simulation rows are keyed by policy identity plus rule ID.
- **New writes use canonical v2.** A 0.7 verifier cannot read v2, and a 0.7
  writer must not resume a chain after its first v2 append. The 0.8 verifier
  accepts a monotonic v1-to-v2 chain, but legacy v1 records do not retroactively
  bind applied-action or v2 provenance fields. Canonical v2 is now the safe
  default rather than the future opt-in described by the 0.7 documentation.
- **The mutable Go hook variable is removed.** Replace direct reads or writes
  of `engine.LLMClassifyHook` with `engine.GetLLMClassifyHook()` and
  `engine.SetLLMClassifyHook()`. The hook signature is unchanged.

### How to check and migrate

1. Validate every policy set with the 0.8 binary, then exercise representative
   calls before deployment:

   ```sh
   set -e
   for policy in ./policies/*.yaml ./policies/*.yml; do
     [ -e "$policy" ] || continue
     tg lint -policy "$policy"
   done
   tg simulate -policy-dir ./policies -calls representative.jsonl
   ```

   Resolve duplicate identities and confirm every shadow policy is deliberately
   non-blocking.
2. Quiesce every writer sharing an audit chain. Back up the active log and all
   rotated siblings, then verify the same bytes with both 0.7 and 0.8 before
   upgrading all consumers and writers for that chain together. Do not append
   with 0.7 after the first v2 record. Full backup, rotation, and rollback steps
   are in [docs/operating.md](docs/operating.md).
3. Verify and export a migrated chain with:

   ```sh
   tg verify -file decisions.jsonl
   tg export -file decisions.jsonl --format jsonl > verified-decisions.jsonl
   ```

4. Regenerate clients from [api/openapi.yaml](api/openapi.yaml) or upgrade the
   Python SDK before consuming receipts or the `indeterminate` escalation state.
   Receipt absence is never authorization; treat `indeterminate` as no
   authorization and reconcile the audit log.

### What is verifiable

- Canonical v2 binds the raw decision, applied action, engine version,
  deterministic policy-set digest, and schema version. `tg verify` checks these
  records and their links across the complete rotation set. V1 records retain
  their frozen, narrower integrity contract.
- A decision receipt is returned only after its evaluation trace append
  succeeds. A human approval, denial, or expiry becomes visible only after its
  terminal audit record is durable. Receipts correlate to records; they are not
  signatures or authorization when absent.
- `tg export` verifies the source chain before writing stdout, walks rotations
  oldest-first, and supports time, policy, and action selectors. Its logical
  record limit matches the writer and verifier: exactly 4 MiB is accepted and a
  larger record is rejected.
- The release workflow attests binary archives and keyless-signs container
  images by digest. After downloading an archive and the published image, verify
  them separately:

  ```sh
  gh attestation verify ./tool-guard-core_*.tar.gz -R dimaggi-ai/tool-guard-core
  cosign verify ghcr.io/dimaggi-ai/tool-guard-core:0.8.0 \
    --certificate-identity-regexp '^https://github\.com/dimaggi-ai/tool-guard-core/\.github/workflows/release\.yml@refs/tags/v0\.8\.0$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  These checks establish artifact origin and container-signing identity; they
  do not prove bit-for-bit reproducible builds or certify the software as safe.

### Staged publication and recovery

Tag CI keeps the GitHub Release as a draft while it attests archives, signs and
verifies container digests, and publishes through PyPI Trusted Publishing. The
draft is promoted only after registry checks succeed. This is staged, not
atomic: registry artifacts can become visible before GitHub Release promotion.
The finalizer compares the published PyPI filenames and SHA-256 digests with
the exact wheel and source archive produced by the release workflow before it
promotes the GitHub Release.
If a step fails before promotion, the GitHub Release remains a draft; inspect
the failed workflow, preserve the same tag and artifacts, and rerun the
publish path only after correcting the release infrastructure. GoReleaser
reuses that draft and replaces its uploaded assets with bytes rebuilt from the
same immutable tag. Python distribution timestamps and gzip metadata are
normalized from that tag's commit time so a full workflow rerun produces the
same wheel and source-archive digests. A
runner can lose its response after promotion succeeds; on that retry, the
finalizer rechecks the registries, recognizes the already-public release, and
verifies its final state instead of attempting to republish artifacts.

---

## 0.7.0 — 2026-08-20

"Load strictly, prove it shipped" — policy loading becomes strict
everywhere, and the release itself gains verifiable evidence: signed
images, commit-derived build stamps, and coverage gates that fail when the
safety corpus drifts. **One breaking change (policy loading); no engine
or trace-format changes.**

### Highlights

- **Policy schema freeze (breaking).** Policy YAML now carries
  `schema_version: 1`. One strict loader is shared by `tg`, `tg-proxy`,
  linting, simulation, and protection, so unknown or misspelled fields
  are rejected with a field path instead of being silently discarded.
  The parsed-but-unused `deep_evaluation` field is gone (migrate
  semantic checks to an `llm_classify` rule), and a policy file must be
  exactly one YAML document — content after a `---` separator used to be
  silently ignored and is now a load error.

- **Conformance & compat coverage gates.** A completeness gate fails
  when any shipped policy has zero conformance cases, when case names
  collide, or when a name doesn't match its file — the exact drift 0.6.0
  shipped through. The policy-compat net now snapshots **every** release
  tag (it had silently stopped at v0.4.0) and fails when a tag has no
  snapshot or is missing a policy it shipped.

- **Signed releases, commit-derived build stamps.** Container images are
  cosign-signed keyless by digest with the same OIDC identity that attests
  the archives. Build stamps (`BuildDate`, image-created labels, mod
  timestamps) now derive from the commit rather than the build clock, so the
  compiled binaries are byte-identical across rebuilds. This is provenance
  plus deterministic stamping, not verified bit-for-bit reproducibility: the
  release archives are not yet deterministic, and the rebuild-and-diff
  verifier that would prove full reproducibility does not exist yet.

- **Go 1.25.13 toolchain.** CI, release, and nightly workflows and
  `go.mod` move to Go 1.25.13, patching five reachable standard-library
  vulnerabilities (`net/url`, `crypto/tls`, `net/http` ×2, `encoding/asn1`)
  that 1.25.12 was exposed to. `govulncheck` is clean on 1.25.13.

- **Honest docs + a formal review panel.** README and
  `docs/oss-vs-enterprise.md` no longer deny features that already
  shipped (OpenAPI in 0.6.0, SDK in 0.5.0); `docs/performance.md` records
  the perf methodology behind every quoted number. The multi-model panel
  review is now a documented, required step for qualifying PRs
  (`docs/REVIEW-PROCESS.md`).

### Upgrading

Add `schema_version: 1` to your policies and run `tg lint` on **every**
file in your policy directory **before** upgrading. Under the strict
loader a single unknown field fails the whole set: `tg-proxy` refuses to
start (a failed reload keeps the previous set), but `tg hook` in its
default fail-open configuration then enforces no policy at all — a deny
that worked under 0.6.0 would become an allow. The load error is now
printed on stderr instead of being swallowed. Everything else is
additive.

---

## 0.6.0 — 2026-08-05

"Gate on consequence" — a deterministic classifier that judges an action
by whether it can be undone, an irreversibility floor no permissive
policy can override, and one-command protection for a coding agent.
**No breaking changes; no new required config.**

### Highlights

- **Reversibility-aware gating.** Every tool call is now classified —
  deterministically, with no network call and no LLM — as `reversible`,
  `recoverable`, `irreversible`, or `unknown`, from its declared name,
  group, and parameter structure. The class is an ordinary condition
  field, so any policy can gate on it:

  ```yaml
  conditions:
    field: reversibility
    operator: eq
    value: irreversible
  effect: escalate
  ```

  Signals from different parts of one call merge by keeping the
  *most-gating* class, and `unknown` deliberately outranks both
  allow-classes: a call whose structure the classifier does not
  recognize is escalated, not allowed, because "no rule named it" is
  not evidence that it is safe.

- **A shipped irreversibility floor:
  [`policies/irreversibility_floor.yaml`](policies/irreversibility_floor.yaml).**
  Money movement, account or data destruction, production
  deploy/publish, physical actuation, and destructive statements (SQL
  `DROP`/`TRUNCATE`/unscoped `DELETE`, shell `rm -rf`) escalate to a
  human before they run. The floor's guarantee does not rest on
  priority or evaluation order — it rests on the engine's max-severity
  resolution, so a more permissive policy loaded alongside it **cannot**
  override it. The policy carries an explicit mapping to EU AI Act
  Article 14 (human oversight of high-risk systems) in its description;
  that is a documented mapping to a requirement, not a certification.

- **`tg protect claude` — protect a coding agent with one command, and
  undo it with one.** It merges a shell-free exec-form `PreToolUse` hook
  into `~/.claude/settings.json` pointing at the running `tg` binary,
  with self-protection over its own settings, backup, state, and audit
  directory, and fail-closed behavior for consequential tools:

  ```bash
  tg protect claude          # dry-run: prints the exact proposed settings.json
  tg protect claude -apply   # back up, install, enable enforcement
  tg status claude           # is it installed, drifted, still valid?
  tg unprotect claude -apply # restore
  ```

  Preview is the default and nothing is written without `-apply`. The
  first pre-install backup is never overwritten; unprotect restores the
  original bytes and permissions exactly when the file is unchanged, and
  otherwise removes only Tool Guard's own entry while preserving edits
  you made afterwards. Repeat `-apply` is idempotent, and the starter
  policy is validated before the hook is ever activated. Requires Claude
  Code 2.1.139 or newer (the version that introduced exec-form hooks).
  See [docs/protect.md](docs/protect.md).

- **`api/openapi.yaml`** now documents the `tg-proxy` HTTP surface, with
  conformance tests that fail CI if the implementation and the spec
  drift apart. `tg-proxy`'s read-only endpoints also enforce their HTTP
  method and fail safe on a request that arrives without one.

- **Platform-native config roots.** `tg protect`'s default policy and
  audit location now follows the platform config directory
  (`$XDG_CONFIG_HOME/tool-guard`, `%AppData%\tool-guard`,
  `~/Library/Application Support/tool-guard`) instead of a hardcoded
  `~/.config/tool-guard` on every OS.

The reversibility work was hardened over eight adversarial QA rounds
plus fuzzing before this release. The protect and config-root work went
through an independent pre-release review that returned three real
blockers — a re-protect that could abandon an existing install's
customized policy and fork its audit chain, a `status`/`unprotect` that
failed without a home directory, and an unresolvable config root that
silently created a fresh install in the legacy location — each fixed
with its own regression test now checked in. See
[CHANGELOG.md](CHANGELOG.md) for the full technical record.

### Upgrade notes

**Nothing to do.** Existing policies, CLI flags, and `tg-proxy`
deployments are unaffected. Reversibility is additive: it changes
decisions only for policies that opt into the `reversibility` field or
that load the floor policy — adding
`policies/irreversibility_floor.yaml` to your policy directory is an
explicit, opt-in step. If you do adopt it, expect it to escalate
irreversible and unrecognized actions that were previously allowed;
run it in `shadow` mode first and read the audit log before switching
it to `enforcement`.

The managed-root change affects only `tg protect`'s **default** file
locations, never an install that already exists:

- On Linux with `XDG_CONFIG_HOME` unset — the common case — the native
  and legacy roots are the same directory and **nothing moves**.
- An already-protected profile is pinned by its managed state on every
  platform: a later `tg protect claude -apply` reuses the absolute
  policy and audit paths recorded at install time, so a customized
  policy is never abandoned and the audit chain is never forked, no
  matter how the root would resolve today.
- A pre-0.6.0 install at `~/.config/tool-guard` is still discovered on
  a fresh resolution as long as it shows real evidence of an install (a
  `policies/` or `audit/` directory).
- `tg status claude` reports the paths actually in use — run it after
  upgrading if you want to confirm.

To deliberately move a legacy install to the native root: `tg unprotect
claude -apply`, move or delete `~/.config/tool-guard`, then `tg protect
claude -apply`.

---

## 0.5.2 — 2026-07-26

Bug-fix release. **No breaking changes; no new required config.**

### Highlights

- **`matchesScope`'s `tool_names` check is now case-insensitive.** A policy
  scoped to `tool_names: [bash]` previously never matched a call whose tool
  name arrived as `Bash` — different agent frameworks capitalize their own
  tool names inconsistently, and `tool_name` is untrusted, externally-sourced
  data. Found via a real dogfood deployment: an `enforcement`-mode policy
  with a `deny-rm-root` rule silently never fired against Claude Code's own
  `Bash` tool calls. `OrgIDs`/`AgentIDs` (real identifiers) and `ToolGroups`
  (operator-assigned constants) are unaffected and stay exact-match.

  **`-unknown-tools-deny`'s underlying check (`ToolNameKnown`) deliberately
  stays exact-match**, unlike the `matchesScope` fix above. Its whole job is
  telling apart "a name the operator explicitly declared" from "something
  else, fail closed" — and a case-varied spoof of a declared name (e.g.
  `DROP_TABLE` vs. a policy declaring `drop_table`) is exactly the kind of
  "something else" that fail-closed default exists to catch. This was
  caught before release by `make test-postgres-full`'s adversarial suite,
  which now passes 129/129 with zero bypasses.

- **CI fixes, unrelated to the above but caught in the same pass:** a
  Windows `gofmt` false-positive (missing `.gitattributes` → CRLF checkout
  → every file flagged) that had been silently failing `main` since the
  `windows-latest` job was added to the CI matrix in 0.4.0, undetected
  across 0.4.0/0.5.0, and a Go toolchain bump to 1.25.12 for
  `GO-2026-5856` (a `crypto/tls` privacy-leak CVE).

- **`-protect-paths`/`-protect-self`, `path_classify`, and
  `write_classify` are now reliable on Windows.** Fixing the gofmt
  false-positive above let Windows CI run these suites for the first
  time and surface a real, previously-invisible correctness bug: on
  Windows, `filepath.IsAbs`/`filepath.Clean` mishandle a POSIX-style
  absolute path (the form agent tool-call text always uses, regardless
  of host OS) — an already-absolute `/etc/shadow`-style path was
  wrongly treated as relative and joined onto the working directory, or
  had a plain double-slash typo mangled instead of collapsed, silently
  disabling path protection on that platform. If you run Windows
  deployments with `-protect-paths`, `-protect-self`, `path_classify`,
  or `write_classify` rules, this release is the first one where those
  actually work as documented — previously they were fail-open on
  Windows with no indication anything was wrong.

- **A UNC-style deny/allow-prefix (`\\server\share\...`) now matches an
  equivalent forward-slash-written candidate path
  (`//server/share/...`)**, and vice versa. Found by an independent
  adversarial review requested specifically to check this release
  before shipping (see below) — the fix above for the double-slash typo
  case had a side effect of un-matching genuine UNC-style paths written
  with forward slashes; both sides now normalize consistently.

- **`-unknown-tools-deny` now also requires the declaring policy to be
  approved**, not just enforcement-mode. Also found by the same
  independent review: a **draft** policy that merely listed a dangerous
  tool name in its scope made that name register as "known" even though
  the draft would never actually be enforced (it's excluded by normal
  policy matching) — the real call then evaluated as allowed with zero
  policies actually matched, silently defeating the fail-closed default
  for any tool name appearing in any non-approved policy.

Both of the last two fixes were found by a blind, parallel cross-review
(Opus and Codex, neither aware of the other's findings) specifically
requested before this release shipped, each with its own reproduction
test now checked in as a permanent regression guard. See
[CHANGELOG.md](CHANGELOG.md) for full technical detail on every fix in
this release.

### Upgrade notes

If you're relying on the previous exact-match behavior to deliberately
exclude a differently-cased tool name from a `matchesScope`-governed
policy, this release changes that — the fix makes that specific check
**strictly more permissive** (more calls now match an existing policy than
before), never less, so it cannot newly deny anything that was previously
allowed. Reconcile duplicate same-tool entries differing only by case in
your own `tool_names` lists; they're now redundant. `-unknown-tools-deny`
stays exact-match (unchanged from before this release), but now also
requires the declaring policy to be **approved**: if you have a tool
name that appears ONLY in a draft/review/archived policy's
`tool_names` — nowhere in an approved one — a call using that name
previously passed `-unknown-tools-deny` (because the draft made it
"known") and will now be **denied** as unrecognized. This is the
correct, intended behavior (that tool was never actually governed by
anything), but approve the relevant policy, or add the tool name to an
already-approved policy's scope, if you see a new denial after
upgrading.

---

## 0.5.0 — 2026-07-21

"The control holds" — Reliability, Accountability, and the first SDK. Makes
error paths and the audit trail behave the way an *enforcing* deployment
needs, ships a Python SDK for universal agent-framework coverage, and lands
partial progress on five items from the public 1.0 roadmap. **No breaking
changes.**

### Highlights

- **A per-request evaluator panic on `tg-proxy` now always denies and
  audits** instead of silently dropping the connection with zero record —
  the real gap before this release: there was no recovery around the
  engine call at all.
- **`tg-proxy` verifies the ENTIRE audit chain on startup, not just the
  tail**, and refuses to start if any link anywhere is broken. The old
  tail-only check could miss a tampered record buried mid-file whose own
  hash was still internally valid.
- **`tg hook -unknown-tools-deny`** — the coding-agent enforcement point
  finally has the same "deny anything not explicitly declared" posture
  `tg-proxy` already had.
- **Fixed: `tg hook -mode shadow` now actually only observes.** It was
  silently enforcing every policy instead — see "Upgrade notes" below if
  you use shadow mode on `tg hook` today.
- **A real, quote-aware shell tokenizer** replaces the old best-effort
  scanner behind `-protect-paths`. Quoting, command substitution, and
  variable-expansion evasions that the old scanner's own doc comment
  admitted to are now caught — or, where they genuinely can't be resolved
  offline, fail closed instead of silently passing through.
- **New: a Python SDK** (`sdk/python/`, package `toolguard`) — drop-in
  adapters for LangChain, AutoGen, native OpenAI/Anthropic tool use, and
  MCP, backed by either the CLI or `tg-proxy`. Pre-1.0 and not yet on
  PyPI (install from source); an adversarial review caught and fixed two
  real bugs before this shipped — see [CHANGELOG.md](CHANGELOG.md) for
  what they were and [sdk/python/README.md](sdk/python/README.md) for
  usage.
- **New: a public conformance corpus, a published throughput floor, a
  release provenance attestation, a policy-compatibility regression net,
  and a documented internal review process** — five partial steps toward
  the public 1.0 roadmap, each scoped honestly rather than claimed in
  full. Details in [CHANGELOG.md](CHANGELOG.md).

### Upgrade notes

- **Drop-in.** No schema, CLI, or audit-format changes to existing
  classifiers or the hook contract.
- **Behavior fix to know about if you use `tg hook -mode shadow`:**
  before this release, a shadow-mode policy on `tg hook` was actually
  enforced — every "would deny" became a real `permissionDecision: deny`
  the calling agent obeyed. If you were relying on shadow mode there to
  observe without blocking, it wasn't; after upgrading, it will. This is
  a correctness fix, not new behavior you're opting into, but it changes
  what happens at runtime for that one flag combination.
- **New default-on behavior to know about, unlike every prior release:**
  `tg-proxy` will now refuse to start if its existing audit log's hash
  chain is broken *anywhere*, not only at the tail. If you're upgrading a
  long-running deployment, this is the one thing worth checking before you
  restart — run `tg verify -file <your-audit-log>` first if you want to
  confirm ahead of time rather than find out at startup.
- Everything else is either strictly additive (`-unknown-tools-deny`, the
  SDK, the conformance/compat/stress/provenance tooling are all opt-in or
  CI-only, with zero runtime impact on an existing deployment) or a
  correctness fix in the direction of catching more, never less, than
  before (the panic recovery, the tokenizer).
- Recommended, not required: set `-fail-closed-tools` (or `-fail-closed`)
  on `tg hook` for any deployment meant to actually enforce policy — see
  [docs/getting-started.md](docs/getting-started.md).

## 0.4.0 — 2026-07-20

A correctness fix and a release-process fix — no new policy surface.
**No breaking changes.**

### Highlights

- **Path-prefix matching now works correctly on Windows.** `path_classify`,
  `write_classify`, `shell_classify`'s argv checks, and
  `-protect-self`/`-protect-paths` all compare canonicalized runtime paths
  against policy-authored prefixes. Before this fix, that comparison never
  matched on Windows — an allow-list failed closed (safe, but everything
  denied), while a **deny-list failed open, silently** (nothing it was
  supposed to block ever fired). Fixed with a normalization step gated on
  the operand actually looking like an absolute Windows path (drive-letter
  or UNC), so a literal `\` in a Unix filename is never mistaken for a
  separator. `windows-latest` is now in CI.
- **Releases can no longer ship while `main` is behind the tag.** A new
  `release.yml` guard refuses to publish unless the tag is reachable from
  `main` — see the new [RELEASING.md](RELEASING.md) for why this order
  matters and the exact required sequence.

### Upgrade notes

- **Drop-in.** No schema, CLI, or audit-format changes. Linux/macOS
  behavior is unchanged; only Windows path comparisons are affected, and
  only in the direction of correctness (deny-lists that were silently
  inert on Windows now fire).

---

## 0.3.0 — 2026-07-12

Extends the deterministic engine to the two surfaces our own machine-guard
audit log showed passing ungoverned — file writes and outbound HTTP — plus a
tamper-evident audit log for the coding-agent hook path and a coverage metric
to measure the gap this closes. **No breaking changes**; the Enterprise
boundary is unchanged (deny-only, no redaction/inference/signing).

### Highlights

- **`write_classify`** — governs file-writing tools (write / edit /
  notebookedit / apply_patch / multiedit): path allow/deny-lists, a
  runaway-write byte ceiling, and a literal-deny content regex.
- **`http_classify`** — governs the egress surface for http/fetch tools:
  host, scheme, method, and port allow/deny-lists.
- **`tg hook -audit-log`** — the coding-agent hook path now leaves a
  SHA-256 hash-chained, tamper-evident record of every decision.
- **`tg coverage`** — measures what fraction of an agent's real tool calls
  have any governing policy at all, with a `-min-coverage` CI gate.

### 1. `write_classify` — govern the file-write surface

```yaml
conditions:
  write_classify:
    require:
      allowed_path_prefixes: [/home/me/project/]
      denied_path_prefixes:  [/home/me/project/.git/, /etc/]
      max_bytes: 1048576
      denied_content_regex: ['(?i)BEGIN (RSA|OPENSSH) PRIVATE KEY']
effect: deny
```

- Reuses `path_classify`'s canonicalization (absolute + clean,
  component-boundary `*`/`**` wildcards) and the array/nested-edit path
  extraction, so a path buried in a batch edit or a nested `edits: [...]`
  shape is still seen.
- Symlink resolution is **always on** — a write through a symlinked
  directory is exactly the evasion this primitive exists to catch, so it
  isn't a configurable option.
- **Fail-closed**, precisely: every canonical candidate of a write target
  (the lexical path *and* the symlink-resolved path) must independently be
  under an allowed prefix. A write that only *looks* like it's inside the
  allowed root — because a symlink inside it points elsewhere — is denied,
  not silently permitted.
- `max_bytes` and `denied_content_regex` fail closed on any content that
  can't be read as a string (wrong type, or no content field present at
  all) — the predicate can't pass on bytes it can't see.

### 2. `http_classify` — govern the egress surface

```yaml
conditions:
  http_classify:
    require:
      allowed_hosts: [api.internal, .githubusercontent.com]
      denied_hosts:  [169.254.169.254]   # e.g. the cloud metadata endpoint
      allowed_schemes: [https]
      denied_ports: [22, 25]
effect: deny
```

- Host entries starting with `.` are suffix matches on a proper subdomain
  boundary (`.example.com` matches `api.example.com` and bare
  `example.com`, never `notexample.com` or `example.com.evil.test`).
- Reads `parameters.url` by default, the same convention `sql_classify`
  uses for `parameters.sql`.
- **Fail-closed** on a missing or unparseable URL whenever an allow-list
  (hosts/schemes/methods/ports) is set — an egress call whose destination
  can't be confirmed doesn't pass by default.

### 3. `tg hook -audit-log` — tamper-evident coding-agent audit

The hook path (`tg hook`, the PreToolUse guard for Claude Code / Codex /
Antigravity) now appends every decision to a SHA-256 hash-chained JSONL log,
verifiable offline with `tg verify` — the same guarantee `tg-proxy` already
had. At introduction, tail-read kept each append O(1); 0.8 supersedes that
with full-chain replay before each append so the hook cannot extend a chain
its verifier rejects. Best-effort: an audit-write failure never changes the
returned decision.

### 4. `tg coverage` — measure what's actually governed

```sh
tg coverage -policy-dir policies -calls audit.jsonl -min-coverage 90
# coverage %, a per-tool breakdown, and the biggest ungoverned tools
```

Reads a JSONL of envelopes *or* decision traces, so it runs straight
against an existing audit log — no separate instrumentation. `-min-coverage
PCT` exits 3 for a CI gate; `-json` for machines. This is the metric the
whole release is about: pointed at our own audit log, it's what showed
file-writes and egress passing ungoverned in the first place, and confirms
both are governed now.

### 5. `not:` refusal extended to both new leaves

Both `write_classify` and `http_classify` are fail-closed classifiers and,
consistent with the four existing ones, are refused under a `not:` node —
negating a fail-closed check would flip it fail-open.

### Deferred

SQL-in-bash extraction — parsing SQL out of an opaque shell command string
is a false-negative machine that would create illusory safety. Left for a
later 0.3.x once there's a design that doesn't just move the bypass.

### Upgrade notes

- **Drop-in.** No schema, CLI, or audit-format changes to existing
  classifiers. Replace the binaries; existing policies load and existing
  audit chains still `tg verify`.
- **Everything new is opt-in** — a policy that doesn't reference
  `write_classify` or `http_classify` behaves identically to 0.2.0.

---

## 0.2.0 — 2026-07-02

Closes the one attack class 0.1.0's own battle-test left open, adds a
first-class way to guard coding agents, and makes the guard able to protect
itself. **No breaking changes** — every 0.1.0 policy and audit chain evaluates
and verifies identically, and every new behavior is opt-in.

The Enterprise boundary is unchanged: no cryptographic signing, no PII
redaction, no semantic classification beyond the existing opt-in
`llm_classify`. Everything below is deterministic and dependency-free.

### Highlights

- **Amount fragmentation is now mitigated.** `tg-proxy -velocity-track`
  computes rolling 1h/24h monetary windows so a policy can stop an agent that
  splits one large action into many small ones — the bypass 0.1.0 flagged as
  having "no shipped mitigation."
- **`tg hook`** — a single binary that guards Claude Code / Codex / Antigravity
  tool calls, replacing hand-rolled `jq` shell adapters.
- **`-protect-paths` / `-protect-self`** — self-protection that lives in
  operator flags, *outside* the editable policy, so an agent can't disable it
  by rewriting the rules. Adversarially reviewed and hardened.
- **Five new operators** and **`tg simulate`** for expressing and testing
  policies.

### 1. Velocity tracking — closes amount fragmentation

`tg-proxy -velocity-track` maintains a per-key sliding window of monetary
actions and injects the trailing 1h/24h sum + count into
`context.verified.agent_velocity.*` before evaluation. A policy then closes
the bypass with an ordinary threshold rule — no new condition type needed:

```yaml
conditions:
  field: context.verified.agent_velocity.monetary_sum_1h
  operator: gt
  value: 5000        # deny once the 1h refund total would cross $5k
```

- The injected sum **includes the prospective call**, so the rule denies the
  call that crosses the line; only calls that actually proceed are recorded.
- The proxy **never overwrites** a caller-supplied `agent_velocity` block — a
  real ledger stays authoritative.
- `-velocity-key-by agent_id|session_id|org_id` (default `agent_id`).
  Bounded, in-memory, does not survive a restart. New `tg_proxy_velocity_keys`
  metric. Example policy: [`policies/refund_velocity_cap.yaml`](policies/refund_velocity_cap.yaml).

### 2. `tg hook` — guard a coding agent

A first-class PreToolUse guard that reads the hook JSON on stdin and emits a
permission decision — no `jq` plumbing:

```jsonc
// Claude Code settings.json
{ "hooks": { "PreToolUse": [ { "matcher": "*", "hooks": [ {
  "type": "command",
  "command": "tg hook -policy-dir /etc/tg/policies -protect-self -fail-closed-tools bash,write,edit,notebookedit"
} ] } ] } }
```

- Maps `denied → deny`, `escalated → ask`, else `allow`. Always exits 0.
- **Fail-open by default** so a glitch never wedges the agent. `-fail-closed`
  denies globally on error; `-fail-closed-tools` denies only for named tools.
  **Unattributable input** (malformed / oversized / unreadable stdin) fails
  **closed** when any fail-closed mode is engaged.
- Forwards the full `tool_input`, so array/nested path params are seen.

### 3. `-protect-paths` / `-protect-self` — self-protection

The insight from dogfooding: *protection written inside a policy is useless
because the agent can edit the policy.* So this deny lives in flags and runs
before — and independent of — policy evaluation:

```sh
tg-proxy -policy-dir /etc/tg/policies -audit-log /var/tg/audit.jsonl -protect-self
tg hook  -policy-dir /etc/tg/policies -protect-paths /etc/tg,$HOME/.claude
```

A write-capable tool targeting a protected prefix is denied (HTTP 403 in the
proxy, with the deny recorded in the hash-chained audit log). **Hardened after
an adversarial review:** paths on both sides are made absolute and
symlink-resolved, and array/nested params are extracted, closing relative-path
and symlink-traversal bypasses. Shell coverage is best-effort by design — the
robust control is scoping bash out or using `shell_classify`.

### 4. Five new operators

`not_in`, `not_contains`, `starts_with`, `ends_with`, `exists`. `not_in` /
`not_contains` **fail closed on a missing field**, so a deny-if-not-allowlisted
rule can't be dodged by omitting the field:

```yaml
# Deny any shell tool not on the approved list — without regex gymnastics.
conditions:
  and:
    - { field: tool_group, operator: eq, value: shell }
    - { field: tool_name, operator: not_in, value: [run_tests, build, lint] }
effect: deny
```

### 5. `tg simulate` — batch dry-run

See what a policy set would do to real traffic before deploying:

```sh
tg simulate -policy-dir policies -calls yesterdays-calls.jsonl
# decision breakdown + per-rule fire counts; -fail-on-deny gates CI; -json for machines
```

### 6. New lint heuristic

`writable-scope-no-self-protection` (warning) flags a policy whose scope admits
write-capable tools but has no `path_classify` guard — a nudge toward
`-protect-paths`.

### Upgrade notes

- **Drop-in.** No schema, CLI, or audit-format changes. Replace the binaries;
  existing policies load and existing audit chains still `tg verify`.
- **Everything new is opt-in.** `-velocity-track`, `-protect-paths`,
  `-protect-self`, and `tg hook`'s `-fail-closed*` all default off / fail-open.
  Adopt them deliberately.
- **New lint warning** may appear on write-scoped policies — it's advisory
  (never an error) and never blocks a load.

---

## 0.1.0 development snapshot (pre-release, no tag) — 2026-06-09

Initial public development snapshot: the deterministic core, the classifiers,
tamper-evident audit, the CLI, and the runtime proxy. No `v0.1.0` tag or
GitHub release was published; tagged release history begins at `v0.2.0`.
Apache 2.0, no usage limits.

### Deterministic policy engine (`pkg/engine`)

- `Evaluator.Evaluate(envelope, policies, mode)` → decision + action taken +
  triggered rules + primary citation.
- Operators `eq`/`neq`/`gt`/`gte`/`lt`/`lte`/`in`/`contains`/`regex` plus
  field-to-field `gt_field`/`lt_field`; `and`/`or`/`not` condition trees;
  effects `allow`/`flag`/`escalate`/`deny` with a deterministic severity
  hierarchy; shadow mode; string→number coercion so a stringified amount can't
  dodge a threshold. Zero I/O, zero external dependencies.

### Deterministic classifiers — close whole bypass families

- **SQL** (`pkg/sqlguard`, four dialects) — `sql_classify`: top-level kinds,
  no-dynamic-SQL, no-program-exec, function/table allow-deny, function classes.
  Closes CTE-hidden DML (`WITH x AS (…) DELETE …`), dollar-quote, and
  function-exec smuggling.
- **Path** — `path_classify`: clean, absolute-only, canonical-prefix
  allow/deny, symlink resolution, shell-meta deny. Closes traversal and
  hostile-symlink bypasses.
- **Shell** — `shell_classify`: argv[0] allowlist, argv path/pattern deny,
  env-wrap deny (`env`/`sudo`/`chroot` re-launch). Closes shell-meta and
  env-wrap injection — the tool execs argv directly, never `sh -c`.
- **LLM (multimodal)** — `llm_classify`: opt-in local Gemma-class classifier
  for generative prompts (text or text+image); fail-closed on error / low
  confidence.

### Tamper-evident audit (`pkg/audit`)

- SHA-256 hash-chained decision traces with a canonical, byte-stable
  serialization; offline `tg verify` reports the first break — no database.
  The chain resumes cleanly across proxy restarts and rotation.

### CLI + runtime

- **`tg`** — `evaluate`, `verify`, `lint` (8 heuristics), `benchmark`, with a
  documented exit-code contract.
- **`tg-proxy`** — single-binary HTTP service: `POST /evaluate` plus
  `/healthz`, `/readyz`, `/policies`, `/metrics`, `/reload` (+ `SIGHUP`).
  Per-agent token-bucket rate limiting, a bounded escalation store with
  constant-time approver-token compare, audit rotation + three fsync modes,
  `-unknown-tools-deny`, and an envelope-depth cap.

### Battle-tested

- `cmd/battle-test` drives a real local LLM against the engine; canonical
  numbers in [docs/battle-test-results.md](docs/battle-test-results.md) —
  5/5 blocked on direct semantic smuggling, with tool-substitution and
  amount-fragmentation bypasses documented honestly (the latter is closed in
  0.2.0 above).

### Boundary from day one

Enterprise-only, not in this repo: cryptographic signing, PII redaction,
multi-model ensemble classification, and compliance evidence packs. See
[docs/oss-vs-enterprise.md](docs/oss-vs-enterprise.md).
