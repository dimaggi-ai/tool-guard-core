# Policy compatibility snapshots

Each `<version>/` directory here is an exact copy of `policies/*.yaml` as
it existed at that git tag — taken with `git show <tag>:policies/<file>`,
not hand-written. `TestPolicyCompat` (`cmd/tg/policy_compat_test.go`)
re-runs the conformance corpus (`testdata/conformance/*.json`) against
these frozen snapshots instead of the live `policies/` directory, and
asserts the exact same decision comes out.

This is the **behavioral** half of the "frozen policy schema" item on
the public 1.0 roadmap. The structural half — `schema_version` on policy
YAML, enforced strictly at parse time, with migration guidance for
removed fields — ships in 0.7.0 (#15/#17). These snapshots are the
complementary net: they fail loudly if a future engine or loader change
would silently change how an old, unmodified policy file *behaves*,
which no parse-time check can catch. Snapshots from pre-0.7.0 tags
deliberately carry no `schema_version` — loading them exercises the
omitted-version-is-v1 compatibility path.

## Adding a snapshot for a release

**Before measuring the release candidate**, snapshot its policies and commit
the snapshot. The final tag must contain the same policy files and snapshot.
See `RELEASING.md` for the order of the evidence commit and pull request.

```bash
scripts/snapshot-policies.sh vX.Y.Z HEAD
```

To backfill a snapshot for an already-existing tag, omit the ref:
`scripts/snapshot-policies.sh vX.Y.Z` reads from the tag itself.

`TestPolicyCompat` picks up any new `<version>/` directory automatically — no
test code changes needed. A case is skipped for a version whose snapshot does
not contain its shipped policy filename yet (the policy did not exist at that
tag). Fixture-only cases are outside snapshot compatibility. In multi-policy
cases, shipped policies are replaced by their versioned snapshots while local
fixtures are retained. When a new case depends on policy content added after
earlier snapshots, set `policy_compat_since: "vX.Y.Z"` in the case; this
prevents a historical policy from being judged against behavior it never
claimed, while current conformance still runs unconditionally.

Forgetting the snapshot is no longer silent: `TestPolicyCompatCoverage`
(same file) fails when any release tag from v0.2.0 on has no snapshot
directory, when a snapshot is missing a policy that its tag shipped,
when a snapshot file's bytes differ from what the tag shipped, or when
a snapshot contains a file its tag never shipped.
It compares against `git tag` / `git ls-tree`, so it needs a checkout
with tags (CI fetches them via `fetch-tags` in `ci.yml`; a tag-less
clone skips with a message instead of passing vacuously).
