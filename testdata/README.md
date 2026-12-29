# Engine test data

Run `cargo test -p tg-policy --test golden -- --nocapture` from the repository root.
The test builds the C batch reader with Make and a C compiler. On Windows the link cases use junctions.

* `engine/golden/` holds one JSON object per line. The operator and classifier cases were generated once and answered by release 0.8.1. The tests only read the saved data.
* `engine/hashes.tsv` holds the policy set hash that release 0.8.1 computes for each file in `conformance/` and in the releases up to 0.8.1 in `policy-compat/`. An existing policy file must keep its hash, because the audit log names it.
* `conformance/` holds 115 cases. `cargo test -p tg-cli --test conformance` runs all of them. The golden test repeats the 52 cases with version 1 policies against the answers of release 0.8.1, and 310 cases against the ten releases up to 0.8.1 in `policy-compat/`. The other 63 cases use version 2 policies, which 0.8.1 cannot load.
* `engine/retired.jsonl` holds 48 results for the removed reversibility field, twelve calls for each of the releases 0.6.0, 0.7.0, 0.8.0 and 0.8.1. The test checks their calls and decisions against the fixtures and verifies that compilation rejects the field.
* `hookconformance/` holds sanitized inputs with expected decisions. The engine reads each input in its agent format and applies the protected path from the fixture. Shell file cases stay in `engine/tests/shell/cases.py`.

## Add a case

Give the row a unique `name`, repository-relative `policies`, a caller `mode` of `enforcement` or `shadow`, and a single-line `call` stored as a string. Preserve duplicate keys and escapes.
Work out the expected result from the policy, or run release 0.8.1 on the same call, and store it in `expect`. An input error is stored as `{"error":"json"}`.

For a reviewed change, keep the reference result in `was`, explain the change in `reason` and record the approved result in `expect`. A policy parse failure uses `{"error":"policy"}`.
The runner expands `/__golden__` to its scratch directory, pads `pad_to` cases with spaces and replaces `@content@` with `content_size` copies of the letter a.
