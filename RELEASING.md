# Releasing Tool Guard Core

Use a clean Linux x86-64 checkout with full history and tags. Replace
X.Y.Z below with the stable release number. Use Python 3.12 with
`build==1.5.0` and `twine==7.0.0`, GoReleaser 2.18.3, Rust 1.101.0
with rustup, cargo-zigbuild 0.25.1 and Zig 0.15.2. The CI setup is in
`scripts/setup-cross.sh`. Start each reproducibility check with an empty
output directory.

## Prepare the release

1. Complete the [panel review](docs/REVIEW-PROCESS.md) for changes to the
   engine, loader, SDK, audit or release workflows. Record each finding
   and its disposition on the pull request or in the findings log.
2. Check the version numbers, dated changelog entry, comparison link,
   release notes and README limitations. Run the documented commands.
   Confirm the tag is unused locally and on the remote. Check that PyPI
   trusts `dimaggi-ai/tool-guard-core`, workflow `release.yml`, environment
   `pypi` for the `tool-guard-core` distribution.
3. Commit the final sources and policies. Run the following commands.
   The agent measurement starts twelve short sessions with your own
   logins. Test hooks exist only in temporary folders. A missing hook or
   a failed control blocks the release.

```sh
scripts/snapshot-policies.sh vX.Y.Z HEAD \
  && python3 scripts/agents-check.py run \
  && python3 scripts/agents-check.py verify --binaries bin \
  && git add testdata/policy-compat/vX.Y.Z docs/evidence/agents.json \
  && git commit -m "Record release policies and agent results for vX.Y.Z"
```

Hosted CI and release preflight run `python3 scripts/agents-check.py verify` to
check source tree hashes and measured binary digest format; maintainers verify
the exact measured executables locally with `--binaries bin` right after running
the checks.

Merge the reviewed commit into main. Repeat the measurement if either
source tree changed. Refresh the snapshot if the policies changed.

## Verify and publish

Check out the exact remote main commit. Keep the tag local until every
check passes. The SDK derives its version from that tag.

If a check fails after you create the local tag but before you push it,
confirm that the tag is absent from the remote and that the reviewed
commit is still at the tip of main. Retry the entire block in a fresh
clone with full history and tags. This keeps the first local tag untouched
and gives both reproducibility checks empty output directories. If the
tag reached the remote, use the workflow retry instructions below.

```sh
git fetch origin --tags \
  && git switch --detach origin/main \
  && make test lint integration policies sdk-test \
  && python3 scripts/agents-check.py verify \
  && git tag -a vX.Y.Z -m "Tool Guard Core vX.Y.Z" \
  && bash scripts/snapshot-policies.sh --check \
  && bash scripts/verify-reproducible.sh .git/reproducible --release \
  && bash scripts/verify-python-reproducible.sh dist/python \
  && python -m twine check dist/python/* \
  && python scripts/verify-python-dist.py dist/python --expected-version X.Y.Z \
  && git fetch origin main \
  && bash scripts/verify-release-tag-head.sh vX.Y.Z origin/main \
  && git push origin vX.Y.Z
```

The workflow checks the tag and agent evidence, runs CI and the policy
suites, then stages a draft with checksums and SBOMs. It attests the
archives, signs and verifies the container manifests, publishes the SDK
via trusted publishing and checks the files on PyPI. It publishes the
draft last. Confirm a clean environment can install and import the SDK.

Retry a transient failure on the same immutable tag. If main advanced,
draft recovery requires the tagged commit to remain its ancestor.
Never move or delete a pushed tag. If the source needs a fix, release
a new patch version.
