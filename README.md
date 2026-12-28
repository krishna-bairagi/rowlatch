# RowLatch

**Let your AI agent write SQL. Never let it drop, lock, or silently cascade-wipe your database.**

[![CI](https://github.com/krishna-bairagi/rowlatch/actions/workflows/ci.yml/badge.svg)](https://github.com/krishna-bairagi/rowlatch/actions/workflows/ci.yml)
[![Release & SLSA](https://github.com/krishna-bairagi/rowlatch/actions/workflows/release.yml/badge.svg)](https://github.com/krishna-bairagi/rowlatch/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Live Zero-Mock Interactive Browser Playground (`v0.7.0`):** https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app

### 3-Second SHA-256 Verified Install (`v0.7.0`)

```bash
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/rowlatch/main/install.sh | sh
rowlatch demo
```

### New in `v0.7.0`: Zero-Downtime Expand-Contract Migration Verifier

Deterministically audits ordered SQL migration sequences (`auditMigrationSequence`) to block missing `SET lock_timeout`, unwaived `DROP/RENAME COLUMN`, `ADD COLUMN ... NOT NULL` without defaults, unvalidated `FOREIGN KEY`/`CHECK` lock scans, and non-`CONCURRENTLY` indexes at 0% FPR.

```bash
rowlatch migrate-lint migrations/*.sql --json
```


### Part of the 5-Layer Autonomous Agent Safety Quintet (`v0.7.0`)

| Plane | Flagship | Live Browser Playground | Responsibility |
| :--- | :--- | :--- | :--- |
| **1. Secrets & Egress** | **[ShroudKey](https://github.com/krishna-bairagi/shroudkey)** | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | Ghost tokens, SigV4, Tier-2 TLS, MCP rug-pull & Dual-Lattice Trifecta |
| **2. Code Causality** | **[AlibiLock](https://github.com/krishna-bairagi/alibilock)** | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | Coding-agent transcript causality, anti-test-gaming & PR dossiers |
| **3. Internal SQL** | **`RowLatch`** | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Postgres/MySQL/SQLite FK cascades, DDL locks, SQL grain & CAS UNDO |
| **4. External APIs** | **[IdemSeal](https://github.com/krishna-bairagi/idemseal)** | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | Side-effect idempotency, 504 read-back, webhooks, Escrow & LIFO sagas |
| **5. Browser / DOM** | **[DomClamp](https://github.com/krishna-bairagi/domclamp)** | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | DOM TOCTOU witness, hidden-AXTree firewall & Live 5-Plane Quintet Studio |
| **6. IaC / Terraform** | **[PlanLatch](https://github.com/krishna-bairagi/planlatch)** | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Terraform & OpenTofu state-lineage, backup-cut & Ed25519 apply airlock |
| **7. Release / Artifacts** | **[RefLatch](https://github.com/krishna-bairagi/reflatch)** | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | npm / PyPI / Git outbound release airlock (`.tgz`/`.whl`/`.tar.gz` + `git-receive-pack`) |

> Track all 5 Flagships, live playgrounds & CI status on the **[AI Lab Radar Dashboard](https://ai-lab-radar-krishna-bairagis-projects-3d510404.vercel.app)**.

---

## Why RowLatch Exists

Every coding or ops agent connected to a real database (`Claude Code`, `Codex`, `OpenCode`, `Postgres MCP`, `Prisma`, `Drizzle`) is one hallucinated query away from a catastrophic incident:

1. **The `%test%` Foreign-Key Cascade Wipe:** You ask the agent to *"clean up test users"*. It runs `DELETE FROM users WHERE email LIKE '%test%';` — matching `billing@contest-media.com`, `finance@attestation.ai`, and `latest-ops@acme.io`, silently cascading across `ON DELETE CASCADE` to wipe orders, paid invoices, and audit history.
2. **Sneaky Mutations Disguised as `SELECT`:** Naive read-only guards miss data-modifying CTEs (`WITH d AS (DELETE FROM orders RETURNING *) SELECT count(*) FROM d`), unknown volatile functions (`SELECT purge_old_users()`), `DO $$ ... $$`, `CALL`, and multi-statement smuggling (`SELECT 1; DROP TABLE invoices;`).
3. **Production `ACCESS EXCLUSIVE` Lock-Queue Outages:** An agent writes `ALTER TABLE orders ADD COLUMN trace_id uuid NOT NULL DEFAULT gen_random_uuid();` or a non-`CONCURRENTLY` `CREATE INDEX`. Tests pass on 50 local rows; production freezes for 15 minutes under a full table rewrite queued behind a long-running analytics query.
4. **Parent-Only ToCToU Races & Unrecoverable Blunders:** Even if a preview snapshots a parent row, a concurrent connection can insert a new child order between preview and approval — changing the cascade blast radius. And full PITR restores wipe every legitimate customer signup written after the blunder.

---

## Architecture

```text
  Claude Code / Codex / OpenCode / ORM CLIs / Postgres Drivers
     ├── PreToolUse Hooks  ──► Blocks prisma --accept-data-loss, drizzle-kit drop, supabase db reset, psql -c
     ├── MCP Server        ──► JSON-RPC 2.0 Airlock (db_schema, db_query, db_propose_mutation, db_commit_proposal, db_undo_mutation)
     └── PGv3 Wire Proxy   ──► Loopback PostgreSQL v3 binary framing (SSLRequest, Simple 'Q', Extended Parse/Bind/Execute/Sync)
                                     │
                                     ▼
  ┌──────────────────────────────────────────────────────────────────────────────────────┐
  │  @rowlatch/core  (ZERO runtime npm deps · Pure TypeScript + Web Crypto)              │
  │  • sql-ast.ts    — Fail-closed Postgres/SQLite lexer, CTE/volatile/tautology prover  │
  │  • cascade.ts    — Recursive FK ON DELETE/UPDATE CASCADE graph & topological sorter  │
  │  • ddl-locks.ts  — PG 15–18 lock-mode matrix, table-rewrite & queue-amp simulator    │
  │  • undo.ts       — Canonical row hashes, planHash & CAS-guarded surgical UNDO.sql    │
  │  • pgwire.ts     — Pure-TS Postgres v3 binary frame codec & Extended Query tracker   │
  │  • orm-hooks.ts  — Shell + subshell ORM/CLI airlock (`exit 2` fail-closed)           │
  │  • receipts.ts   — Web Crypto Ed25519 hash-chained receipts + Trilogy links          │
  │  • sarif.ts      — GitHub Code Scanning SARIF 2.1.0 exporter                         │
  └──────────────────────────┬───────────────────────────────────────┬───────────────────┘
                             ▼                                       ▼
  ┌───────────────────────────────────────────────┐  ┌───────────────────────────────────┐
  │  @rowlatch/daemon                             │  │  apps/playground (Vercel)         │
  │  • External SQLite WAL (~/.rowlatch/projects) │  │  • Bundles REAL @rowlatch/core    │
  │  • Atomic BEGIN IMMEDIATE parent+cascade CAS  │  │  • Live in-browser relational DB  │
  │  • CAS-guarded surgical UNDO executor         │  │  • Real PGv3 hex packet inspector │
  │  • Auth Studio REST + SSE API (127.0.0.1:7551)│  │  • Real Web Crypto Ed25519 lab    │
  └───────────────────────────────────────────────┘  └───────────────────────────────────┘
```

### Non-Negotiable Safety Invariants

- **Zero-Lock Snapshot Blast Radius:** Previews compute exact root + transitive `ON DELETE CASCADE` / `SET NULL` row diffs via read-only snapshot queries — zero write locks held while waiting for human approval.
- **Atomic Dependency-Set ToCToU Guard:** On approval, `commitApprovedMutation()` re-computes BOTH root pre-images AND all cascaded child pre-images inside `BEGIN IMMEDIATE`. If another connection inserts a new child order for an unchanged parent row between preview and commit, `planHash` drifts and RowLatch aborts atomically (`TOCTOU_DRIFT_ABORT`, 0 rows touched).
- **Honest, CAS-Guarded Surgical `UNDO.sql`:** Restores deleted parents before children in FK topological order (`OVERRIDING SYSTEM VALUE` for PG identity columns, skipping generated columns), with Compare-And-Swap guards so concurrent live writes abort cleanly instead of getting clobbered. Refuses to fabricate undo SQL for PK-less tables, `TRUNCATE`, DDL rewrites, or triggers.
- **External Isolated Ledger:** Private Ed25519 keys (`0600`) and SQLite WAL state live outside the repo under `~/.rowlatch/projects/<hash>/` so agents cannot tamper with receipts or self-approve proposals.

---

## 10-Second Quickstart

```bash
git clone https://github.com/krishna-bairagi/rowlatch
cd rowlatch && bun install

# Run the live zero-Docker SQLite disaster, cascade, hook & CAS-UNDO demo (<1s)
bun run demo

# Run all unit, Dual Precision Corpus (12/12 attacks, 0/8 FPR), E2E & PGv3 wire tests
bun test
```

### Key CLI Commands

```bash
# 1. Initialize declarative rowlatch.toml policy
bun run packages/cli/src/index.ts init

# 2. Audit SQL migrations for PG 15-18 ACCESS EXCLUSIVE lock outages & emit SARIF 2.1.0
bun run packages/cli/src/index.ts check migrations/*.sql --sarif rowlatch.sarif

# 3. Run the MCP Database Airlock Server (drop-in replacement for raw sqlite/postgres MCP)
bun run packages/cli/src/index.ts mcp --db ./app.db

# 4. Run the Postgres v3 Binary Wire-Protocol Loopback Proxy
bun run packages/cli/src/index.ts proxy --listen 127.0.0.1:5439 --upstream 127.0.0.1:5432

# 5. Install coding-agent PreToolUse ORM/CLI airlock hooks (exit 2 fail-closed)
bun run packages/cli/src/index.ts hook install claude   # or codex | opencode

# 6. Launch authenticated Local Live Web Studio (127.0.0.1:7551)
bun run packages/cli/src/index.ts studio --db ./app.db

# 7. Verify pinned Ed25519 Database Change Receipt (fail-closed)
bun run packages/cli/src/index.ts receipt verify receipt.json --fingerprint <64-hex-sha256>

# 8. Run 7-point environment & key-isolation diagnostics
bun run packages/cli/src/index.ts doctor
```

---

## 1-Line GitHub Action (CI Migration Lock Gate)

```yaml
- uses: krishna-bairagi/rowlatch@v0.1.0
  with:
    files: "migrations/*.sql"
    dialect: postgres
    sarif: rowlatch.sarif
```

---

## Verification & Precision Gate

- **Dual Precision Corpus Gate:** **12/12** adversarial SQL/DDL/CTE/tautology/wildcard vectors caught (**100% recall**), **0/8** honest engineering SQL controls falsely flagged (**0% FPR**), **5/5** destructive ORM commands blocked (`exit 2`), and **0/5** safe CLI commands blocked (`exit 0`).
- **2-Connection Concurrency Proof:** Verified live on `bun:sqlite` that a concurrent child-row insert on Connection B between preview and commit triggers `TOCTOU_DRIFT_ABORT` with 0 rows mutated.
- **TCP PGv3 Wire Proxy Proof:** Verified live over loopback TCP against `SSLRequest`, `StartupMessage`, Simple Query `'Q'`, and pipelined Extended Query `Parse/Bind/Execute/Sync`.

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

## 5-Plane Autonomous Agent Safety Quintet (`v1.0.0` GA)

All five planes interoperate natively via pinned Ed25519 cryptographic receipts, unified W3C OpenTelemetry OTLP traces, OASIS SARIF 2.1.0 GitHub Code Scanning, SLSA Build Provenance releases, and an offline EU AI Act Art. 12/14/15 + EU CRA + SOC 2 Compliance Evidence Pack:

| Plane | Repository | Runtime Boundary Protected | Live Browser Playground | One-Line Install (`v1.0.0` SLSA) |
| :--- | :--- | :--- | :--- | :--- |
| **1 · Egress & Secrets** | [**ShroudKey**](https://github.com/krishna-bairagi/shroudkey) | Ghost-token secret broker, 3-tier egress proxy, AWS SigV4, MCP rug-pull & config airlock | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/shroudkey/main/install.sh \| sh` |
| **2 · Code & CI Truth** | [**AlibiLock**](https://github.com/krishna-bairagi/alibilock) | Coding-agent claim causality, anti-test-gaming, postcondition & CI sabotage verifier | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/alibilock/main/install.sh \| sh` |
| **3 · SQL & Migrations** | [**RowLatch**](https://github.com/krishna-bairagi/rowlatch) | Snapshot FK-cascade blast-radius prover, PG 15-18 DDL locks, Expand-Contract, RLS & CAS UNDO | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/rowlatch/main/install.sh \| sh` |
| **4 · External APIs & Spend** | [**IdemSeal**](https://github.com/krishna-bairagi/idemseal) | RFC 8785 idempotency, 504 webhook reconciliation, Escrow Outbox, DLQ & financial velocity breaker | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/idemseal/main/install.sh \| sh` |
| **5 · Browser & WebMCP** | [**DomClamp**](https://github.com/krishna-bairagi/domclamp) | Two-phase T0/T1 DOM Witness, clickjack/WCAG/WebMCP firewall & 5-Plane Quintet Compliance Pack | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/domclamp/main/install.sh \| sh` |
| **6 · IaC & Terraform** | [**PlanLatch**](https://github.com/krishna-bairagi/planlatch) | State-lineage `.planlatch/lineage.lock`, backup-independence cut, KMS crypto-shred & Ed25519 apply airlock | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/planlatch/main/install.sh \| sh` |
| **7 · Release & Artifacts** | [**RefLatch**](https://github.com/krishna-bairagi/reflatch) | Outbound `.tgz`/`.whl`/`.tar.gz` & `git-receive-pack` airlock, POSIX `PreToolUse` hook & Ed25519 manifest slots | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/reflatch/main/install.sh \| sh` |

## Empirical Performance (`bun run bench`)

Measured locally on **Bun 1.5.0 (`darwin/arm64`)** — reproduce anytime with `bun run bench` or `bun run bench -- --json`:

| Hot-Path Operation | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `lexSqlStatements` O(n) PG Lexer (100KB hostile SQL) | 0.55 ms | 1.00 ms | 1.06 ms | **158.01 MB/s** |
| `auditSqlSourceCode` O(n) Tokenizer (100KB TS source) | 1.05 ms | 1.86 ms | 2.65 ms | **78.99 MB/s** |
| `auditMigrationSequence + auditTenantIsolation` | 5.63 µs | 10.54 µs | 17.92 µs | **142,687 ops/s** |
| `analyzeSelectGrain` (1:N fanout + 3-row witness) | 3.25 µs | 6.00 µs | 9.42 µs | **258,606 ops/s** |
