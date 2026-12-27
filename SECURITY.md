# Security Policy — RowLatch

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `0.4.x` | Security fixes backported on request |
| `< 0.4.0` | Upgrade to `0.5.x` |

## Threat Model & Security Boundaries

RowLatch enforces fail-closed database mutation airlocks, PostgreSQL 15–18 / MySQL 8.4 DDL lock-queue guards, SQL SELECT grain/join-fanout proofs, CAS-guarded surgical `UNDO.sql`, and Ed25519 Change Receipts:

1. **Fail-Closed SQL Lexer & AST Classifier:** Multi-statement batches, nested block comments, dollar-quoted blocks, data-modifying CTEs (`WITH ... AS (DELETE ...)`), `DO $$`, `CALL`, `COPY`, `EXPLAIN ANALYZE` mutations, and unknown/volatile functions fail closed.
2. **Isolated External State & Keys:** SQLite WAL proposal ledgers and Ed25519 signing keys (`0600`) reside strictly outside the workspace (`~/.rowlatch/projects/<hash>`).
3. **ToCToU Concurrency Protection:** Commits abort with `TOCTOU_DRIFT_ABORT` if rows or FK children change between snapshot preview and commit.
4. **Authenticated Local Studio:** Local Studio binds strictly to `127.0.0.1`, enforces a per-session Bearer token, and rejects DNS-rebinding `Host` headers.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `krishna-bairagi/rowlatch` rather than opening a public issue. Include reproduction SQL/wire frames and expected vs. observed verdicts.
