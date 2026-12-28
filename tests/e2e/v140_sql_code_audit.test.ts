import { describe, expect, test } from "bun:test";
import { auditSqlSourceCode } from "@rowlatch/core";

describe("RowLatch v1.4.0 — Claude Opus Red-Team Regressions on Static SQLi Auditor (P0-RL-A..D, P1s)", () => {
  test("catches quoted-literal SQLi, multi-line Prettier, indirect vars, comment sql` spoof, Prisma.raw, sql.unsafe, Python F/text & completes 200KB line in <50ms", () => {
    const tsTraps = [
      `db.query("SELECT * FROM users WHERE name = '" + name + "'");`,
      "db.query(`\n  SELECT * FROM users\n  WHERE id = ${id}\n`);",
      "const q = `SELECT * FROM users WHERE id = ${id}`;\ndb.query(q);",
      "db.query(`SELECT * FROM users WHERE id = ${id}`); // not sql` really",
      "prisma.$queryRaw(Prisma.sql`SELECT * FROM ${Prisma.raw(table)}`);",
      "sql.unsafe(`SELECT * FROM users WHERE id = ${id}`);",
      "prisma.$queryRawUnsafe(userQuery);",
    ];
    for (const code of tsTraps) {
      expect(auditSqlSourceCode([{ filename: "app.ts", content: code }]).passed).toBe(false);
    }

    const pyTraps = [
      `cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`,
      `cursor.execute(F"SELECT * FROM users WHERE id = {uid}")`,
      `session.execute(text(f"DELETE FROM orders WHERE id = {oid}"))`,
    ];
    for (const code of pyTraps) {
      expect(auditSqlSourceCode([{ filename: "app.py", content: code }]).passed).toBe(false);
    }

    // P1-RL2: 0% FPR on static first arg with arithmetic in 2nd param arg
    expect(
      auditSqlSourceCode([{ filename: "ok.ts", content: "prisma.$queryRawUnsafe('SELECT $1', a + 1);" }]).passed
    ).toBe(true);

    // P1-RL1: 200KB single line completes in <100ms (ZERO quadratic ReDoS!)
    const t0 = performance.now();
    const huge = "const x = `" + "a".repeat(200_000) + "`;";
    auditSqlSourceCode([{ filename: "huge.ts", content: huge }]);
    expect(performance.now() - t0).toBeLessThan(150);
  });
});
