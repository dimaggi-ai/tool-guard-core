# Third-party notices

Tool Guard Core is licensed under the Apache License, Version 2.0. It depends
on the third-party open-source components listed below. None of them are
GPL/LGPL/AGPL; all are compatible with Apache 2.0 redistribution.

## Vendored third-party components

| Component | Source | License | Notice |
|---|---|---|---|
| `third_party/gitleaks` | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Copyright (c) 2019 Zachary Rice (`third_party/gitleaks/LICENSE`) |

## Runtime binary dependency footprint

The modules linked into a compiled binary depend on the binary and build tags:

- **`tg-proxy` (default build, Linux/macOS):** links `gopkg.in/yaml.v3` only
  (1 external module). Windows builds of `tg-proxy` also link
  `golang.org/x/sys/windows` for write-through audit-log rotation.
- **`tg` (default build):** links 72 Go modules — `gopkg.in/yaml.v3`,
  `golang.org/x/sys`, `golang.org/x/mod`, plus the Sigstore, TUF, in-toto,
  protobuf, gRPC, OpenTelemetry, and `go-openapi` dependency tree required for
  native `tg upgrade` release signature and provenance verification.
- **Opt-in strict SQL parsers:** `pg_query_go` (`-tags=pg_strict`),
  `tidb/pkg/parser` (`-tags=mysql_strict`), and `rqlite/sql`
  (`-tags=sqlite_strict`) are build-tagged and excluded from default binaries.

## Direct Go dependencies (14 modules)

Declared in the direct `require` block in `go.mod`:

| Module | Version | License | Purpose |
|---|---|---|---|
| `github.com/cyberphone/json-canonicalization` | v0.0.0-20241213102144-19d51d7fe467 | Apache-2.0 | JCS canonicalization for Sigstore verification (`tg`) |
| `github.com/pganalyze/pg_query_go/v5` | v5.1.0 | BSD-3-Clause | opt-in `-tags=pg_strict` Postgres parser (not in default binaries) |
| `github.com/pingcap/tidb/pkg/parser` | v0.0.0-20260606125118-d568a8528e9c | Apache-2.0 | opt-in `-tags=mysql_strict` MySQL parser (not in default binaries) |
| `github.com/rqlite/sql` | v0.0.0-20260224021119-1b2524a41372 | MIT | opt-in `-tags=sqlite_strict` SQLite parser (not in default binaries) |
| `github.com/secure-systems-lab/go-securesystemslib` | v0.11.0 | MIT | Sigstore / in-toto DSSE verification (`tg`) |
| `github.com/sigstore/protobuf-specs` | v0.5.1 | Apache-2.0 | Sigstore bundle & verification protobuf types (`tg`) |
| `github.com/sigstore/rekor-tiles/v2` | v2.3.0 | Apache-2.0 | Rekor transparency log verification (`tg`) |
| `github.com/sigstore/sigstore` | v1.10.8 | Apache-2.0 | Sigstore cryptographic primitives (`tg`) |
| `github.com/sigstore/sigstore-go` | v1.3.0 | Apache-2.0 | Sigstore bundle verification for `tg upgrade` (`tg`) |
| `github.com/theupdateframework/go-tuf/v2` | v2.4.2 | Apache-2.0 | TUF trusted-root verification for `tg upgrade` (`tg`) |
| `golang.org/x/mod` | v0.42.0 | BSD-3-Clause | semver comparison for `tg upgrade` (`tg`) |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | OS advisory file locking (`tg`); Windows audit rotation (`tg-proxy` on Windows) |
| `google.golang.org/protobuf` | v1.36.12 | BSD-3-Clause | protobuf encoding (`tg` Sigstore verification; `-tags=pg_strict`) |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT + Apache-2.0 | policy YAML loading (`tg`, `tg-proxy`) |

## Full `go.mod` module list (93 modules: 14 direct + 79 indirect)

Generated from `go.mod`, `go list -m -json all`, and `go list -deps` on
2026-12-19. Every license below was verified against the module's LICENSE file
in the Go module cache.

| Module | Version | License | Scope |
|---|---|---|---|
| `github.com/asaskevich/govalidator` | v0.0.0-20230301143203-a9d515a09cc2 | MIT | indirect; `tg` |
| `github.com/blang/semver` | v3.5.1+incompatible | MIT | indirect; `tg` |
| `github.com/cenkalti/backoff/v5` | v5.0.3 | MIT | indirect; `tg` |
| `github.com/cespare/xxhash/v2` | v2.3.0 | MIT | indirect; `tg` |
| `github.com/coreos/go-semver` | v0.3.1 | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/cyberphone/json-canonicalization` | v0.0.0-20241213102144-19d51d7fe467 | Apache-2.0 | direct; `tg` |
| `github.com/digitorus/pkcs7` | v0.0.0-20230818184609-3a137a874352 | MIT | indirect; `tg` |
| `github.com/digitorus/timestamp` | v0.0.0-20231217203849-220c5c2851b7 | BSD-2-Clause | indirect; `tg` |
| `github.com/go-jose/go-jose/v4` | v4.1.4 | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/go-logr/logr` | v1.4.4 | Apache-2.0 | indirect; `tg` |
| `github.com/go-logr/stdr` | v1.2.2 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/analysis` | v0.25.5 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/errors` | v0.22.8 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/jsonpointer` | v1.0.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/jsonreference` | v1.0.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/loads` | v0.25.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/runtime` | v0.33.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/runtime/server-middleware` | v0.30.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/spec` | v0.22.9 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/strfmt` | v0.27.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag` | v0.26.1 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/cmdutils` | v0.27.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/conv` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/fileutils` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/jsonname` | v0.26.1 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/jsonutils` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/loading` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/mangling` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/netutils` | v0.27.0 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/pools` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/stringutils` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/typeutils` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/swag/yamlutils` | v0.27.3 | Apache-2.0 | indirect; `tg` |
| `github.com/go-openapi/validate` | v0.26.1 | Apache-2.0 | indirect; `tg` |
| `github.com/go-viper/mapstructure/v2` | v2.5.0 | MIT | indirect; `tg` |
| `github.com/google/certificate-transparency-go` | v1.3.3 | Apache-2.0 | indirect; `tg` |
| `github.com/google/go-containerregistry` | v0.21.7 | Apache-2.0 | indirect; `tg` |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause | indirect; `tg` |
| `github.com/grpc-ecosystem/grpc-gateway/v2` | v2.29.0 | BSD-3-Clause | indirect; `tg` |
| `github.com/in-toto/attestation` | v1.2.0 | Apache-2.0 | indirect; `tg` |
| `github.com/in-toto/in-toto-golang` | v0.11.0 | Apache-2.0 | indirect; `tg` |
| `github.com/inconshreveable/mousetrap` | v1.1.0 | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/jedisct1/go-minisign` | v0.0.0-20211028175153-1c139d1cc84b | MIT | indirect; opt-in strict SQL / transitive |
| `github.com/letsencrypt/boulder` | v0.20260309.0 | MPL-2.0 | indirect; opt-in strict SQL / transitive; file-level copyleft, Apache-2.0 compatible per [MPL FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) |
| `github.com/oklog/ulid/v2` | v2.1.1 | Apache-2.0 | indirect; `tg` |
| `github.com/opencontainers/go-digest` | v1.0.0 | Apache-2.0 | indirect; `tg` |
| `github.com/pganalyze/pg_query_go/v5` | v5.1.0 | BSD-3-Clause | direct; opt-in strict SQL / transitive |
| `github.com/pingcap/errors` | v0.11.5-0.20250523034308-74f78ae071ee | BSD-2-Clause | indirect; opt-in strict SQL / transitive |
| `github.com/pingcap/failpoint` | v0.0.0-20240528011301-b51a646c7c86 | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/pingcap/log` | v1.1.0 | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/pingcap/tidb/pkg/parser` | v0.0.0-20260606125118-d568a8528e9c | Apache-2.0 | direct; opt-in strict SQL / transitive |
| `github.com/pkg/errors` | v0.9.1 | BSD-2-Clause | indirect; `tg` |
| `github.com/rqlite/sql` | v0.0.0-20260224021119-1b2524a41372 | MIT | direct; opt-in strict SQL / transitive |
| `github.com/sassoftware/relic` | v7.2.1+incompatible | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/secure-systems-lab/go-securesystemslib` | v0.11.0 | MIT | direct; `tg` |
| `github.com/shibumi/go-pathspec` | v1.3.0 | BSD-3-Clause | indirect; `tg` |
| `github.com/sigstore/protobuf-specs` | v0.5.1 | Apache-2.0 | direct; `tg` |
| `github.com/sigstore/rekor` | v1.5.3 | Apache-2.0 | indirect; `tg` |
| `github.com/sigstore/rekor-tiles/v2` | v2.3.0 | Apache-2.0 | direct; `tg` |
| `github.com/sigstore/sigstore` | v1.10.8 | Apache-2.0 | direct; `tg` |
| `github.com/sigstore/sigstore-go` | v1.3.0 | Apache-2.0 | direct; `tg` |
| `github.com/sigstore/timestamp-authority/v2` | v2.1.3 | Apache-2.0 | indirect; `tg` |
| `github.com/spf13/cobra` | v1.10.2 | Apache-2.0 | indirect; opt-in strict SQL / transitive |
| `github.com/spf13/pflag` | v1.0.10 | BSD-3-Clause | indirect; opt-in strict SQL / transitive |
| `github.com/theupdateframework/go-tuf` | v0.7.0 | BSD-3-Clause | indirect; opt-in strict SQL / transitive |
| `github.com/theupdateframework/go-tuf/v2` | v2.4.2 | Apache-2.0 | direct; `tg` |
| `github.com/titanous/rocacheck` | v0.0.0-20171023193734-afe73141d399 | MIT | indirect; opt-in strict SQL / transitive |
| `github.com/transparency-dev/formats` | v0.1.1 | Apache-2.0 | indirect; `tg` |
| `github.com/transparency-dev/merkle` | v0.0.2 | Apache-2.0 | indirect; `tg` |
| `github.com/youmark/pkcs8` | v0.0.0-20240726163527-a2c0da244d78 | MIT | indirect; `tg` |
| `go.opentelemetry.io/auto/sdk` | v1.2.1 | Apache-2.0 | indirect; `tg` |
| `go.opentelemetry.io/otel` | v1.44.0 | Apache-2.0 | indirect; `tg` |
| `go.opentelemetry.io/otel/metric` | v1.44.0 | Apache-2.0 | indirect; `tg` |
| `go.opentelemetry.io/otel/trace` | v1.44.0 | Apache-2.0 | indirect; `tg` |
| `go.uber.org/atomic` | v1.11.0 | MIT | indirect; opt-in strict SQL / transitive |
| `go.uber.org/multierr` | v1.11.0 | MIT | indirect; opt-in strict SQL / transitive |
| `go.uber.org/zap` | v1.28.0 | MIT | indirect; opt-in strict SQL / transitive |
| `go.yaml.in/yaml/v3` | v3.0.4 | MIT + Apache-2.0 | indirect; `tg` |
| `golang.org/x/crypto` | v0.60.0 | BSD-3-Clause | indirect; `tg` |
| `golang.org/x/crypto/openpgp` | v0.1.0-deprecated | BSD-3-Clause | indirect; opt-in strict SQL / transitive |
| `golang.org/x/mod` | v0.42.0 | BSD-3-Clause | direct; `tg` |
| `golang.org/x/net` | v0.64.0 | BSD-3-Clause | indirect; `tg` |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | indirect; `tg` |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | direct; `tg` |
| `golang.org/x/term` | v0.48.0 | BSD-3-Clause | indirect; `tg` |
| `golang.org/x/text` | v0.44.0 | BSD-3-Clause | indirect; `tg` |
| `google.golang.org/genproto/googleapis/api` | v0.0.0-20260526163538-3dc84a4a5aaa | Apache-2.0 | indirect; `tg` |
| `google.golang.org/genproto/googleapis/rpc` | v0.0.0-20260526163538-3dc84a4a5aaa | Apache-2.0 | indirect; `tg` |
| `google.golang.org/grpc` | v1.83.1 | Apache-2.0 | indirect; `tg` |
| `google.golang.org/protobuf` | v1.36.12 | BSD-3-Clause | direct; `tg` |
| `gopkg.in/natefinch/lumberjack.v2` | v2.2.1 | MIT | indirect; opt-in strict SQL / transitive |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT + Apache-2.0 | direct; `tg-proxy`, `tg` |
| `k8s.io/klog/v2` | v2.140.0 | Apache-2.0 | indirect; `tg` |

## License compatibility summary

License distribution across 93 `go.mod` modules plus 1 vendored component (`third_party/gitleaks`, MIT):

- Apache-2.0: 57
- BSD-3-Clause: 15
- MIT: 15
- BSD-2-Clause: 3
- MIT + Apache-2.0: 2
- MPL-2.0: 1
- MIT (vendored `third_party/gitleaks`): 1

**All licenses are Apache-2.0 compatible.** No GPL / LGPL / AGPL modules are
present — verified against `go.mod` and `go list -m -json all` on 2026-12-19.

## How this file is maintained

Regenerate after any `go.mod` or `third_party/` change:

```sh
go list -m -json all
go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}}{{end}}{{end}}' ./cmd/tg | sort -u
go list -deps -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}}{{end}}{{end}}' ./cmd/tg-proxy | sort -u
```

The GoReleaser pipeline (`.goreleaser.yaml`) ships `LICENSE`, `NOTICE`,
`THIRD_PARTY_NOTICES.md`, and `third_party/gitleaks/LICENSE` in every release
archive and emits a machine-readable SBOM via syft.

## Reporting a license issue

If you believe a dependency in this list is misclassified, or notice an
addition not yet documented, open a GitHub issue with the `legal` label or
email `legal@dimaggi.ai`.
