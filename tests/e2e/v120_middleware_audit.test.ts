import { describe, expect, test } from "bun:test";
import { createRowLatchQueryGuard, RowLatchBlockedError } from "@rowlatch/core";

describe("RowLatch v1.2.0 — Claude Opus Audit P1 Hardening on Query Middleware (P1-RL1, P1-RL2)", () => {
  test("rejects unsupported dialect fail-closed and tracks multi-step migration sequence across guard() calls", async () => {
    // P1-RL1: Unknown dialect throws immediately
    expect(() => createRowLatchQueryGuard({ dialect: "mysql" as never })).toThrow();

    // P1-RL2: Multi-step sequence tracks safe expand step and blocks subsequent unwaived contract DROP COLUMN
    const guard = createRowLatchQueryGuard({
      dialect: "postgres",
      blockOnHold: false,
      enforceExpandContract: true,
    });
    const ran: string[] = [];
    await guard.guard(
      "SET lock_timeout = '3s'; ALTER TABLE orders ADD COLUMN region TEXT DEFAULT 'us';",
      async (sql) => {
        ran.push(sql);
      }
    );
    expect(ran.length).toBe(1);

    await expect(
      guard.guard("SET lock_timeout = '3s'; ALTER TABLE orders DROP COLUMN legacy_region;", async (sql) => {
        ran.push(sql);
      })
    ).rejects.toBeInstanceOf(RowLatchBlockedError);
    expect(ran.length).toBe(1);
    guard.resetMigrationHistory();
  });
});
