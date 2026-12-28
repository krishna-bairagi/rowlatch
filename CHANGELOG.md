# Changelog

All notable changes to **RowLatch** are documented in this file.

## [2.0.0] - 2026-12-28

### Added — Enterprise Agent-Safety Platform Milestone
- **GitHub Action Schema-Drift Gate (`action.yml`):** Added `schema-before`, `schema-after`, and `schema-sarif` inputs wiring `rowlatch audit-schema-diff --sarif` into hardened `--no-env-file` CI workflows for native GitHub Code Scanning.
- **Interactive O(n) Prisma & SQL Schema-Drift Auditor Card in Live Playground:** Runs real red-team-hardened `auditSchemaDiff()` directly in the browser comparing destructive `VARCHAR(255)->VARCHAR(10)` narrowing + dropped column + table-level FK `ON DELETE CASCADE` against clean expand-only Prisma schemas with virtual `Post[]` back-relations.

## [1.9.0] - 2026-12-28

### Security Hardening (4th Independent Red-Team Audit — 5/5 P0s + P1 Closed)
- **Schema-Drift Auditor Hardening (`schema-diff.ts`, `P0-RL-1..5`, `P1-RL-1`):** Replaced O(n²) `CREATE TABLE` regex with a strictly linear O(n) single-pass SQL lexer & parenthesis counter (`<15ms` on 6,000 unclosed statements), added MySQL backticks & MSSQL `[...]` identifiers, table-level `FOREIGN KEY ... ON DELETE CASCADE` diffing, brand-new table CASCADE checks, `VARCHAR(255)->VARCHAR(10)` & `@db.VarChar` width/precision narrowing, quote-aware Prisma comment stripping (never truncates `@default("https://...")`), `@map`/`@@map` DB-name keying, and 0% FPR on Prisma virtual `Post[]` back-relations.

## [1.8.0] - 2026-12-28

### Added
- **Prisma & SQL Schema-Drift Auditor (`auditSchemaDiff` + `buildSchemaDiffSarif` + `rowlatch audit-schema-diff --sarif`):** Compares before/after Prisma `schema.prisma` or SQL `CREATE TABLE` DDL to catch dropped models/tables, dropped or narrowed columns (`BigInt->Int`, `Text->Varchar`), nullable-to-required fields without defaults, and newly introduced `ON DELETE CASCADE` relations at 0% FPR on expand-only changes.

## [1.7.0] - 2026-12-28

### Added
- **Deterministic Property-Based Adversarial Fuzz Suite (`tests/fuzz/v170_property_fuzz.test.ts` — 6,502 assertions):** Fuzzes 1,500 hostile SQL strings through `lexSqlStatements` + `auditMigrationSequence` + `auditTenantIsolation` and 1,000 comment-spoofed JS/TS/Python SQLi source files through `auditSqlSourceCode` (100% recall, strict O(n) latency).

## [1.6.0] - 2026-12-28

### Added
- **Reproducible Empirical Latency & Throughput Benchmark Suite (`benchmarks/bench.ts` + `bun run bench`):** Measures p50/p95/p99 and MB/s across the O(n) `lexSqlStatements` PostgreSQL lexer (158.0 MB/s, p50 0.55 ms on 100KB SQL), O(n) `auditSqlSourceCode` tokenizer (79.0 MB/s), migration/RLS auditing (142.7k ops/s), and 1:N `analyzeSelectGrain` witness synthesis (258.6k ops/s), with `--json` output and results documented in `README.md`.

## [1.5.0] - 2026-12-28

### Added
- **GitHub Action Static SQLi Gate (`action.yml`):** Added `code-files` and `code-sarif` inputs wiring `rowlatch audit-code --sarif` into hardened `--no-env-file` CI workflows for native GitHub Code Scanning.
- **Interactive Static SQL-Injection Source Auditor Card in Live Playground:** Runs real O(n) `auditSqlSourceCode()` directly in the browser comparing unsafe string-concat/template/`Prisma.raw` sinks against clean parameterized queries.

## [1.4.0] — 2026-12-28

### Red-Team Hardening of Static SQLi Auditor & Runnable Quickstart (Claude Opus Audit — P0-RL-A..D, P1s)
- **Whole-File O(n) Tokenizer (`P0-RL-A..D`, `P1s`):** Replaced per-line regexes with a single-pass O(n) comment-stripping tokenizer catching quoted-literal SQLi (`"SELECT ... '" + x + "'"`, `f"SELECT ... '{x}'"`), multi-line Prettier queries, indirect variable flows, `Prisma.raw(`, `sql.unsafe(`, Python `F"..."`/`text(f"...")`/`executescript`, eliminating comment `sql\`` spoofs and 200KB quadratic ReDoS (<20ms) with 0% FPR on `$queryRawUnsafe('SELECT $1', a + 1)`.
- **Runnable SDK Quickstart:** Added `examples/quickstart.ts` + `tests/e2e/v140_sql_code_audit.test.ts` (`65/65` active tests passing).

## [1.3.0] — 2026-12-28

### Deterministic Static SQL-Injection & Unsafe Raw-Query Code Auditor
- **Static SQL Code Auditor (`sql-code-audit.ts`):** Added `auditSqlSourceCode()` + `buildSqlCodeAuditSarif()` + `rowlatch audit-code <file...> --sarif <out>` catching JS/TS template-literal SQL interpolation, string concatenation, Prisma `$queryRawUnsafe` interpolation, and Python f-string/`.format()` SQL execution with 0% FPR on `$1`/`?` and `Prisma.sql` tagged templates.
- **Tests:** Added `tests/e2e/v130_sql_code_audit.test.ts` (`64/64` active tests passing).

## [1.2.0] — 2026-12-28

### Hardening of `createRowLatchQueryGuard` (Claude Opus Audit — 0 P0s, P1-RL1..RL2)
- **Strict Dialect Validation (`P1-RL1`):** Fails closed on unknown/unsupported dialects and exposes `guard.dialect`.
- **Session Migration Sequence Tracking (`P1-RL2`):** Buffers safe migration steps across `guard()` calls when `enforceExpandContract: true` (bounded by `maxMigrationHistory`, with `resetMigrationHistory()`).
- **Regression Suite:** Added `tests/e2e/v120_middleware_audit.test.ts` (`63/63` active tests passing).

## [1.1.0] — 2026-12-28

### Drop-In SQL Query Airlock Middleware (`createRowLatchQueryGuard`)
- **In-Process SQL Driver Guard (`query-middleware.ts`):** Drop-in async query interceptor compatible with `pg.Pool`, `postgres.js`, Drizzle, and Prisma `$queryRawUnsafe` running `evaluateSql`, `auditTenantIsolation`, and `auditMigrationSequence` BEFORE any SQL reaches the database wire.
- **Tests:** Added `tests/e2e/v110_query_middleware.test.ts` (`62/62` active tests passing).

## [1.0.0] — 2026-12-28

### General Availability (`v1.0.0` GA — 5-Plane Autonomous Agent Safety Quintet)
- **Stable SemVer v1.0.0 Public API:** Locked `@rowlatch/core` public API contract (`tests/e2e/v100_ga_contract.test.ts`, `61/61` active tests passing) and added `rowlatch --version` (`1.0.0`) with updated CLI help & demo banners.
- **Complete Feature Set:** Single-pass O(n) PostgreSQL SQL lexer, snapshot FK-cascade blast-radius prover, PG 15–18 DDL lock-queue analyzer, Expand-Contract migration verifier & RLS multi-tenant isolation prover with OASIS SARIF 2.1.0, CAS-guarded surgical UNDO.sql, PGv3 & MySQL wire proxies, MCP airlock, Trilogy verifier, SLSA Build Provenance releases, and live Vercel playground.

## [0.9.0] — 2026-12-28

### Unified OASIS SARIF 2.1.0 & GitHub PR Code Scanning
- **Migration & RLS SARIF 2.1.0 (`buildMigrationAuditSarif`, `buildRlsAuditSarif`):** Emits OASIS SARIF 2.1.0 (`ROWLATCH.MIG_*`, `ROWLATCH.RLS_*`) via `rowlatch migrate-lint --sarif <out>` and `rowlatch rls-audit --sarif <out>`.
- **GitHub Action (`action.yml`):** Added `migrate-sarif`, `rls-file`, and `rls-sarif` inputs running isolated via `--no-env-file`.
- **Tests:** Added `tests/e2e/v090_sarif_audit.test.ts` (`60/60` active tests passing).

## [0.8.0] — 2026-12-28

### Security Hardening (Claude Opus Red-Team Audit — P0-11 through P0-15 + P1s)
- **Single-Pass PostgreSQL SQL Lexer (`sql-lexer.ts`):** Built an O(n) single-pass state-machine lexer (`'...'`, `E'...'`, `"..."`, `$tag$...$tag$`, `--`, nested `/* */`) shared across `migration-lint.ts` and `rls-tenant.ts` so SQL string literals (`SELECT '--';`) can never smuggle DDL or spoof keywords.
- **Migration Verifier (`migration-lint.ts`):** Blocked `DO`/`EXECUTE`/`DROP TABLE`/`DROP SCHEMA`/`TRUNCATE`, enforced 64KB cap + linear comma-action splitting (eliminating 6.3s ReDoS -> <4ms), eliminated false positive on `ADD CONSTRAINT ... CHECK (c IS NOT NULL) NOT VALID`, caught `CREATE INDEX "concurrently"` and `SET lock_timeout = 0`, and scoped waivers to a single statement.
- **RLS & Multi-Tenant Prover (`rls-tenant.ts`):** Scanned `codeWithoutLiterals` for header `SET search_path`, blocked `BYPASSRLS`, `OWNER TO`, `SET row_security = off`, `ALTER FUNCTION ... RESET search_path`, and `USING ((true))`; scanned all DML/CTE/TABLE/COPY/quoted/ONLY/comma joins and required `WHERE` tenant conjunct without `OR`.
- **Trilogy Verifier (`trilogy.ts`):** Enforced fail-closed rejection when any linked plane artifact is stripped or a fingerprint pin is supplied without its artifact.
- **Regression Suite:** Added `tests/regression/v080_audit_hardening.test.ts` (`59/59` active tests passing).

## [0.7.0] - 2026-12-28

### Added
- **Deterministic RLS & Multi-Tenant Predicate Isolation Prover (`auditTenantIsolation` + `rowlatch rls-audit`)**: blocks `DISABLE ROW LEVEL SECURITY`, `DROP POLICY`, unpinned `SECURITY DEFINER` without `SET search_path`, permissive `USING (true)` policies, and unscoped multi-tenant SQL queries at 100% recall / 0% FPR.
- **Native SPKI-PEM Trilogy Interop**: verifies real exported `ShroudKey` (`shroudkey.receipt.v1`) and `AlibiLock` (`alibilock.dossier.v1`) receipts directly alongside `RowLatch` receipts.
- **Interactive Expand-Contract Migration Verifier Playground**, `rowlatch migrate-lint` CLI, SLSA Build Provenance (`release.yml`), and hardened `--no-env-file` Composite Action (`action.yml`).

## [0.6.0] — 2026-12-28

### Added
- **Zero-Downtime Expand-Contract Migration Verifier (`packages/core/src/migration-lint.ts`):** Deterministically audits multi-step SQL migration sequences for missing `SET lock_timeout`, unwaived `DROP/RENAME COLUMN`, `ADD COLUMN ... NOT NULL` without default, unvalidated `FOREIGN KEY`/`CHECK` lock scans, and non-`CONCURRENTLY` indexes (100% recall / 0% FPR corpus gate).

## [0.5.0] — 2026-12-27

### Added
- **PostgreSQL `EXPLAIN (FORMAT JSON)` Cost & Seq-Scan Guard (`packages/core/src/otlp-explain.ts`):** Deterministically blocks runaway large Sequential Scans, Nested Loop row blowups, excessive total planner cost, and external disk sorts before execution.
- **Unified OpenTelemetry OTLP/HTTP JSON Trace Exporter (`buildRowLatchOtlpTracePayload`):** Zero-dependency `ExportTraceServiceRequest` span emitter mapping SQL verdicts, cascade blast radius, DDL lock hazards, and grain witnesses to OTel spans.
- **Real Headless Chrome Playwright Playground E2E CI (`tests/browser/`):** Verifies Cascade Wipe, Grain Witness (`PROVEN_BUG_WITH_WITNESS`), MySQL 8.4 dialect, strict CSP, and zero HTTP `4xx/5xx` directly in GitHub Actions CI.

## [0.4.0] — 2026-12-27

### Added
- **SQL `SELECT` Grain, Join-Fanout, Kleene 3VL & 3-Row Witness Prover:** Parses DDL primary/unique/FK constraints (`parseDdlGrainCatalog`) and proves 1:N join aggregation inflation, Galindo-Legaria `LEFT JOIN` collapse, and nullable `NOT IN` 0-row wipeouts with minimal 3-row counterexamples and 1-click CTE fixes.
- **Interactive Grain Witness & MySQL 8.4 Playground Tabs:** Live in-browser execution using `@rowlatch/core`.

## [0.3.0] — 2026-12-27

### Added
- **MySQL 8.4 Binary Wire Codec (`COM_QUERY` / `ERR_Packet`) & InnoDB Online DDL Analyzer:** Detects `ALGORITHM=COPY` table rebuilds, metadata lock stalls, and destructive queries on MySQL 8.4.

## [0.2.0] — 2026-12-27

### Added
- **Real PostgreSQL 16 Live CI Introspection & Wire Proxy E2E.**
- **3-Plane Trilogy Proof Bridge (`ShroudKey` + `AlibiLock` + `RowLatch`) & Historical Policy Replay.**

## [0.1.0] — 2026-12-27

### Added
- Initial release: Zero-Docker SQL mutation airlock, transitive FK-cascade simulator, PG 15–18 DDL lock-queue analyzer, ToCToU drift abort, CAS-guarded surgical `UNDO.sql`, PGv3 binary wire proxy, MCP airlock, Local Studio, and Vercel Browser Playground.
