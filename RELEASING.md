# Releasing Tool Guard Core

This is the exact, required order. Tagging out of this order is how
`v0.3.0` shipped a working GitHub Release while `main` — and every
`blob/main/...` link the Release page itself points to (CHANGELOG.md,
Release-Notes.md, README) — still showed the *previous* version for
two days. `release.yml` now has a CI guard that refuses to publish a
release whose tag is not `main`'s exact current HEAD, but don't rely on the
guard catching it after the fact — do it right the first time.

## The order

Before starting, verify that branch protection requires reviewed pull
requests on `main`. Stop if that requirement is missing. Include the snapshot
and harness evidence in the release pull request. Run builds and tests in
disposable guests without host credentials.

1. **Freeze the reviewed candidate on a release branch.** Finish the code,
   policies, tests, workflows and reviews first. Bring the branch up to date
   with `origin/main`, do any squash or rebase now, and commit the policy
   snapshot:
   ```bash
   git fetch origin
   git switch release/vX.Y.Z
   git merge-base --is-ancestor origin/main HEAD   # must succeed
   scripts/snapshot-policies.sh vX.Y.Z HEAD
   git add testdata/policy-compat/vX.Y.Z
   git commit -m "test: policy-compat snapshot for vX.Y.Z"   # skip if unchanged
   git status --porcelain --untracked-files=all   # must print nothing
   git rev-parse HEAD                             # the candidate commit
   ```
   The snapshot belongs in the candidate for two reasons. The tag's own test
   run requires it (`TestPolicyCompatCoverage`), and it is not a documentation
   or evidence file, so `make release-binding` rejects it if it lands after
   the measurement. Run the full test suite before step 2, but expect the
   harness manifest tests to fail if the retained manifest is from an older
   candidate. No other failure is acceptable. From here on, do not amend,
   rebase or squash the candidate.

2. **Measure the clean candidate once.** `make verify-harnesses` makes paid
   model calls. Get the maintainer's explicit consent for this run, at this
   commit, before starting it:
   ```bash
   make verify-harnesses
   ```
   If the run fails, keep its output and find the cause. A retry is another
   paid run and needs new consent. A smoke run
   (`make verify-harnesses-smoke`) is never release evidence.

3. **Commit the evidence as a child of the candidate before opening the pull
   request.** The checks compare the retained manifest with the files and
   history of the branch. Copy `manifest.json` from the run's directory under
   `var/verify/`, then regenerate the table:
   ```bash
   cp var/verify/RUN/manifest.json docs/evidence/harness-manifest.json
   TG_UPDATE_HARNESS_EVIDENCE=1 go test ./cmd/tg/ \
     -run TestSupportMatrixEvidenceBlockMatchesManifest -count=1
   # Update the measured commit, versions and results in the hand-written docs.
   git add docs/evidence/harness-manifest.json docs/support-matrix.md \
     CHANGELOG.md Release-Notes.md
   git commit -m "docs: harness evidence for vX.Y.Z"
   make release-binding
   go test ./... -race -count=1
   ```
   After the candidate, only top-level `*.md` files, Markdown files under
   `docs/`, and `.json`, `.jsonl` or `.txt` files in `docs/evidence/` may
   change. Any other change, including a review fix or a source change merged
   from `main`, makes a new candidate: return to step 1. The old measurement
   does not cover it.

4. **Open the pull request and merge it with a merge commit.** Push the
   release branch only with the maintainer's consent. Wait for every required
   check and review on the final head. For each Checks or Release run,
   a maintainer must start isolated Linux and macOS validation for the exact
   workflow SHA and attempt. An independent reviewer inspects both logs and
   submits the signed confirmation when approving `local-validation`.
   For retries, select **Re-run all jobs** and repeat validation and approval
   for the new attempt. If `main` moved, merge `origin/main` into the branch
   and compare the result with the measured commit. If any file outside
   the list in step 3 changed, return to step 1 and measure a new candidate
   with fresh consent. Only documentation and evidence changes from that
   list can proceed directly to rerunning `make release-binding` and the checks.

   Use **Create a merge commit**. A squash or rebase merge removes the measured
   commit from `main`'s history, and the evidence checks then fail. If the
   repository settings do not allow merge commits, stop and ask the maintainer.
   Do not bypass branch protection.

5. **Verify the exact final `main` before pushing the immutable tag.**
   Wait for the `Checks` run on the merge commit to pass. Set `APPROVED_SHA`
   to that run's full merge commit ID. Obtain maintainer consent before
   creating the local tag. In a clean checkout, stop on any error.
   ```bash
   git fetch origin
   git switch --detach origin/main
   test "$(git rev-parse HEAD)" = "${APPROVED_SHA:?set the reviewed merge SHA}" || exit 1
   git status --porcelain --untracked-files=all   # must print nothing
   measured="$(mktemp -d)"
   bash scripts/rebuild-measured-tg.sh "$measured"
   make release-binding TG="$measured/tg"
   go build ./... && go vet ./... && go test ./... -race -count=1
   git tag -a vX.Y.Z -m "Tool Guard Core vX.Y.Z"
   rm -rf .git/go-reproducible dist/python
   bash scripts/verify-go-reproducible.sh .git/go-reproducible --release
   bash scripts/verify-python-reproducible.sh dist/python
   python3 scripts/verify-python-dist.py dist/python --expected-version X.Y.Z
   git fetch origin
   bash scripts/verify-release-tag-head.sh vX.Y.Z origin/main
   ```
   `make release-binding` confirms that the measured commit is an ancestor of
   this `main`, that only documentation and evidence changed after it, and that
   the rebuilt `tg` is the measured binary. It makes no model calls.
   `setuptools-scm` derives the final Python version from the local tag, so the
   Python exact-version check runs against the local tag. Both reproducibility
   scripts refuse a nonempty output directory, so the `rm` line clears output
   from an earlier run or release. The last command confirms that `main` did
   not move while the checks ran.

   The tag is still local at this point. If any command fails, delete the local
   tag and do not push it. Fix the cause through a pull request, then repeat
   this step on the new `main`. A fix outside the documentation and evidence
   files needs a new candidate from step 1.

6. **Push the tag** with the maintainer's explicit consent. After the
   approval in step 4, the Release workflow stages artifacts, attests build
   provenance, signs and verifies the container images, publishes to PyPI
   and finally publishes the GitHub Release.
   ```bash
   git push origin vX.Y.Z
   ```

7. **Watch the Release workflow.** After approval, preflight verifies the tag
   resolves to `origin/main`'s exact HEAD and fails immediately, before any
   build/publish work, if it does not. If a transient failure leaves an
   unpublished draft release, re-run the failed workflow for the same tag.
   On that re-run, `scripts/verify-release-workflow-state.sh` detects the
   draft, and the check accepts a `main` that has advanced, provided the tag
   commit is still its ancestor.
   If the release commit itself needs a change, do not delete or move the
   pushed tag: the public Go module proxy and checksum database may already
   have recorded it, and they cannot change a recorded version. The v0.8.0
   tag was re-created after the proxy recorded it, so the proxy and the git
   tag now resolve to different commits. Fix
   `main` through a pull request and release the next patch version from step 1. A repository ruleset,
   added after v0.8.0, blocks updating or deleting `v*` tags.

## Before tagging at all

- `CHANGELOG.md` has a dated `## [X.Y.Z]` section (promoted out of
  `## [Unreleased]`), and its link footer has a `[X.Y.Z]:
  .../compare/vPREV...vX.Y.Z` entry.
- `Release-Notes.md` has a matching `## X.Y.Z — date` section, in the
  same style as the existing entries, with every command in it
  actually run and confirmed to work as written.
- `README.md`'s "Known limitations" callout and any version-specific
  prose are current.
- `go build ./... && go vet ./... && go test ./... -race -count=1` is
  green, fresh, at the exact commit being tagged — not "was green
  earlier this session."
- No `v X.Y.Z` tag already exists locally or on `origin`
  (`git tag --list vX.Y.Z`).
- PyPI trusted publishing is configured for distribution `tool-guard-core`,
  repository `dimaggi-ai/tool-guard-core`, workflow `release.yml`, and GitHub
  environment `pypi`. This is a one-time maintainer-side PyPI configuration;
  the workflow intentionally has no long-lived upload token.
- `make api-check` is green. If the release intentionally changes the exported
  Go API, the compatibility impact and baseline refresh followed the process in
  `docs/api-stability.md`.
- Any change to policy evaluation, the policy loader, the SDK, audit
  integrity, or a release workflow in this release has been run through
  the internal review checklist in `docs/REVIEW-PROCESS.md` — as a
  multi-model **panel review** (see "Panel review" there), run on each
  qualifying PR **before it merged**, with the disposition table posted
  as a top-level PR comment (or, for work landed without a PR, recorded
  in that document's findings log) — and log-worthy findings added to
  the findings log, not left only in PR comments.

After the release workflow succeeds, verify the SDK from a clean environment:

```bash
python3 -m venv /tmp/toolguard-install-check
/tmp/toolguard-install-check/bin/pip install "tool-guard-core==X.Y.Z"
/tmp/toolguard-install-check/bin/python -c "import toolguard"
```

## Why this exists

`release.yml`'s tag-push trigger only ever looked at the tag — never
at whether `main` had caught up to it. A tag on a branch that never
got merged into `main` still builds and publishes a completely valid
GitHub Release (binaries, SBOMs, container image, changelog excerpt —
all correct, all from the right commit). The only thing wrong is
everything a visitor sees by default: the repo homepage, `git clone`
with no branch specified, and the Release page's own links to
`blob/main/CHANGELOG.md` / `blob/main/Release-Notes.md` — all still
serving the prior release. The CI guard in `release.yml` turns that
from a silent, easy-to-miss gap into a hard failure on the next
release attempt.

## Go artifact reproducibility

Use Go 1.26.12 and the official GoReleaser 2.18.3 binary. Keep
`--parallelism=1` on release builds so the binary order in archives is deterministic. The local Go
verification command above builds every target twice and compares binaries
and archives. The release workflow repeats this check and verifies each actual
upload archive before generating SBOMs. Existing attestations and container
signatures remain separate checks.

See [Rebuild Go release artifacts](docs/reproducible-builds.md) for the
independent tagged-source rebuild and published checksum comparison.
