# Pre-release review

Before merging changes to evaluation, loading, the SDK, audit integrity or
release workflows, run a maintainer-led panel on the pull request.
Before tagging, check the record against [RELEASING.md](../RELEASING.md).
This internal process provides no third-party assurance.

## Checks

1. Compare the recorded decision with the action the caller enforces.
   Include shadow policies and mixed policy sets.
2. Check how the caller handles an unknown action or tool. Identify which
   results explicitly permit execution.
3. Exercise the real dispatcher and adapter, including argument conversion.
4. Test errors, timeouts, unexpected status codes and incomplete records.
   Confirm the tool stayed idle when required.
5. Match documentation, release claims and examples to observed behavior.
6. Confirm that CI runs the relevant tests on the release platforms.

## Panel and record

Use models from different providers in parallel. Give a release engineer
and a verifier repository access. Have the engineer trace the release
timeline and the verifier reproduce findings and record cleared checks.
Give two other readers only the diff. Ask each to identify unsupported
claims and missing evidence. An optional product review is advisory.

Each reviewer returns `APPROVE`, `APPROVE-WITH-NITS` or `REQUEST-CHANGES`,
with ranked findings, severity, file and line, and a concrete fix.
The maintainer verifies each finding. Corroborate a single diff-only
finding or record why that was impossible. Resolve disagreements with
evidence. A vote cannot settle a finding.

Post a top-level PR comment identifying reviewers, revision and disposition
for each finding. Record a fix, refutation with evidence, reason for declining
or follow-up issue. Never defer a blocker or major finding. Resolve all
change requests before merge. Maintainers enforce this prerequisite.

## Review of 0.9.0

Models from three providers wrote the new engine, compiler, proxy and
installer. A model from another provider reviewed each part, and
corrections went back to a reviewer. Random tests compared the decisions
with 0.8.1. The [changelog](../CHANGELOG.md) lists the intended differences.
