# Contributing to Tool Guard Core

Use a C11 compiler, stable Rust with rustfmt and Clippy, Make and Python 3.
The integration tests also use Node.js. On Windows use a MinGW shell, GCC
and the GNU Rust toolchain.

```sh
make build
make test lint integration policies
make sdk-test
```

Cargo builds the programs in `target/release`. Use the copies in `bin`
for local testing. On Linux the release programs are linked statically
and the copies in `bin` are not. Run `make -C engine test` for the C tests
alone. On Linux, `make -C engine sanitize` and `make fuzz` also need Clang.

## Changes

- Add a regression test for each fix. If a test was wrong, explain the
  corrected expectation in the commit. Keep existing coverage.
- Put domain rules in policy files. Include calls that should pass and
  calls that should stop. Use `tg test FILE` to check the examples.
- Document the case a new lint rule detects. Give it a lowercase ID such
  as `scope-no-tool-group` and test both positive and negative cases.
- Preserve every existing canonical trace format. New fields in the
  canonical representation require a new version and verification tests
  for earlier records.
- Justify new dependencies in a separate commit. Run
  `python3 scripts/notices.py` after changing the lockfile. Changes to
  LICENSE or NOTICE require a reason and sign-off.
- Include before and after measurements for performance changes. Use
  `make benchmark` for the CLI benchmark.

Start commit subjects with the affected area and a short imperative
summary. Reference the regression ID when one exists. Explain any
migration, update public documentation and record visible changes in
the Unreleased section of CHANGELOG.md.

Follow [the review process](docs/REVIEW-PROCESS.md) before merging.
See [SECURITY.md](SECURITY.md) for private reports and
[RELEASING.md](RELEASING.md) for the release steps.
