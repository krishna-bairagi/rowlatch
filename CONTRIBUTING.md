# Contributing to RowLatch

Thank you for contributing to **RowLatch** — the zero-Docker database mutation airlock, FK-cascade blast-radius prover, PG 15–18 / MySQL 8.4 DDL lock-queue analyzer, SQL SELECT grain witness, and PGv3/MySQL wire proxy for AI agents.

## Development Setup

```bash
bun install
bun run typecheck
bun test
bun run test:ui   # Real Headless Chrome Playwright playground verification
```

To run the live PostgreSQL 16 integration suite locally:
```bash
ROWLATCH_TEST_PG_URL=postgres://user:pass@127.0.0.1:5432/db bun test tests/e2e/v020_trilogy_replay_pg.test.ts
```

## Non-Negotiable Engineering Invariants

1. **Fail-Closed SQL Analysis:** Ambiguous syntax, comments inside keywords, multi-statement smuggling, or volatile functions must never silently auto-approve.
2. **Dual Precision Corpus Gate:** Every new SQL/DDL/grain rule must pass 100% recall on attack fixtures and 0% false-positive blocks on clean engineering controls in `tests/corpus/`.
3. **Honest Guarantees:** Never claim CAS `UNDO.sql` is possible for PK-less tables, PK mutations, or irreversible DDL.
4. **Zero-Violation CSP UI:** Both `apps/playground` and `apps/studio` must pass `bun run test:ui` with zero console errors, zero CSP violations, and zero HTTP `4xx/5xx`.
