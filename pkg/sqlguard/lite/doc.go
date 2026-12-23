// Package lite provides tokenizer-based SQL classifiers for all four
// supported dialects (postgres, mysql, sqlite, mssql) using a single
// shared codebase. This is the OSS default — pure Go, no cgo, ~5 MB
// binary contribution.
//
// The strict variants in pkg/sqlguard/{postgres,mysql,sqlite} use
// real parsers (pg_query_go via cgo, pingcap/tidb/pkg/parser, rqlite/sql)
// and are accessible via build tags:
//
//	go build -tags pg_strict,mysql_strict,sqlite_strict ./cmd/tg-proxy
//
// Lite vs strict trade-off:
//
//   - lite is a tokenizer-driven first-keyword classifier with a state
//     machine for modifying-CTE detection. Covers every attack class
//     enumerated in the bruteforce suites (DROP/DELETE/UPDATE/INSERT,
//     COPY FROM PROGRAM, DO/EXECUTE, modifying CTE, dangerous PG
//     functions). It does not check the grammar, so it also classifies
//     text that a server rejects.
//   - strict is the literal Postgres grammar (via pg_query_go) and
//     equivalent for MySQL / SQLite. Highest accuracy, biggest binary.
//
// Limits of lite:
//
//   - Tables lists what a query or a DML statement reads and writes, and the
//     table that CREATE, ALTER, DROP, TRUNCATE, LOCK or GRANT names. It can
//     miss names in maintenance and metadata statements (VACUUM, ANALYZE,
//     CLUSTER, REINDEX, DESCRIBE, SHOW ... IN, EXPLAIN CREATE ...), the names
//     of sequences, types and indexes, and the new name of a renamed table.
//     Gate the statement kind (top_level_kinds) as well as the tables.
//   - In a T-SQL procedure, function or trigger body without semicolons, the
//     table of some nested ALTER and CREATE INDEX statements can be missing.
//     Such a statement has UsesDynamicSQL set.
//   - The text is read as UTF-8, as on a UTF-8 connection.
//   - MySQL: a server in ANSI_QUOTES mode reads "x" as a name and other
//     servers read it as a string. lite allows for both. The strict MySQL
//     backend reads it as a string. NO_BACKSLASH_ESCAPES mode is not modelled.
//
// Both report identical Classification shapes, so the engine and
// policy YAML are unchanged.
package lite
