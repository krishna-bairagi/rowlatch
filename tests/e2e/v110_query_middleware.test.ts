import { describe, expect, test } from "bun:test";
import { createRowLatchQueryGuard, RowLatchBlockedError } from "@rowlatch/core";

describe("RowLatch v1.1.0 — Drop-In SQL Query Airlock Middleware (`createRowLatchQueryGuard`)", () => {
  test("executes safe tenant-scoped SQL and blocks unscoped DELETE, non-concurrent index & missing tenant_id BEFORE executor runs", async () => {
    const guard = createRowLatchQueryGuard({
      dialect: "postgres",
      blockOnHold: true,
      enforceTenantIsolation: true,
      enforceExpandContract: true,
    });

    let executedCount = 0;
    const fakeExecutor = async (sql: string) => {
      executedCount++;
      return { sql, rows: 1 };
    };

    // 1. Clean tenant-scoped SELECT executes normally
    const res = await guard.guard("SELECT id, email FROM users WHERE tenant_id = 'org_1' AND id = 42;", fakeExecutor);
    expect(res.rows).toBe(1);
    expect(executedCount).toBe(1);

    // 2. Unscoped DELETE blocked BEFORE executor runs
    await expect(guard.guard("DELETE FROM users;", fakeExecutor)).rejects.toBeInstanceOf(RowLatchBlockedError);
    expect(executedCount).toBe(1);

    // 3. Missing tenant_id WHERE filter blocked BEFORE executor runs
    await expect(guard.guard("SELECT * FROM users WHERE id = 42;", fakeExecutor)).rejects.toBeInstanceOf(RowLatchBlockedError);
    expect(executedCount).toBe(1);

    // 4. Non-concurrent CREATE INDEX blocked BEFORE executor runs
    await expect(guard.guard("CREATE INDEX idx_email ON users(email);", fakeExecutor)).rejects.toBeInstanceOf(RowLatchBlockedError);
    expect(executedCount).toBe(1);
  });
});
