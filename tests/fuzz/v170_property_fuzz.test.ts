import { describe, expect, test } from "bun:test";
import {
  auditMigrationSequence,
  auditSqlSourceCode,
  auditTenantIsolation,
  lexSqlStatements,
} from "@rowlatch/core";

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("RowLatch v1.7.0 — Deterministic Seeded Property-Based Adversarial Fuzz Suite", () => {
  test("O(n) SQL lexer, migration linter & RLS prover: 1,500 fuzzed hostile SQL strings never crash or hang", () => {
    const rng = mulberry32(0x5eed1706);
    const tokens = [
      "SELECT ",
      "DELETE FROM users ",
      "ALTER TABLE orders ",
      "DROP COLUMN x",
      "CREATE INDEX idx ON users(a)",
      "/* ",
      " */ ",
      "-- comment\n",
      "$$dollar;quote$$",
      "$tag$body$tag$",
      "'single''quote'",
      "E'esc\\'str'",
      '"ident""name"',
      ";\n",
      "WHERE tenant_id = $1 ",
      "DISABLE ROW LEVEL SECURITY",
      "USING (true)",
    ];
    const t0 = performance.now();
    for (let i = 0; i < 1500; i++) {
      let sql = "";
      const n = 3 + Math.floor(rng() * 14);
      for (let j = 0; j < n; j++) sql += tokens[Math.floor(rng() * tokens.length)]!;
      const stmts = lexSqlStatements(sql);
      expect(Array.isArray(stmts)).toBe(true);
      const mig = auditMigrationSequence([{ filename: `m_${i}.sql`, sql }]);
      expect(mig.schemaVersion).toBe("rowlatch.migration_audit.v1");
      const rls = auditTenantIsolation(sql);
      expect(rls.schemaVersion).toBe("rowlatch.rls_audit.v1");
    }
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  test("O(n) Static SQLi tokenizer: 1,000 fuzzed JS/TS/Python files with injected SQLi sinks maintain 100% recall & bounded O(n) speed", () => {
    const rng = mulberry32(0x5eed1707);
    const jsVectors = [
      'const q = "SELECT * FROM users WHERE name = \'" + input + "\'";\nawait db.query(q);',
      "await db.query(`DELETE FROM orders WHERE id = ${req.id}`);",
      "await prisma.$queryRaw(Prisma.sql`SELECT * FROM ${Prisma.raw(tbl)}`);",
      "await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`);",
    ];
    const pyVectors = [
      'cursor.execute(f"SELECT * FROM users WHERE name = \'{name}\'")',
      'cursor.execute(F"""DELETE FROM orders WHERE id = {oid}""")',
      'session.execute(text(f"SELECT * FROM invoices WHERE org = {org}"))',
    ];
    const commentNoise = [
      "// sql` spoof comment\n",
      "/* Prisma.sql` fake */ ",
      "# safe parameterized\n",
    ];

    const t0 = performance.now();
    for (let i = 0; i < 1000; i++) {
      const isPy = rng() < 0.4;
      const noise = commentNoise[Math.floor(rng() * commentNoise.length)]!;
      const vec = isPy
        ? pyVectors[Math.floor(rng() * pyVectors.length)]!
        : jsVectors[Math.floor(rng() * jsVectors.length)]!;
      const filename = isPy ? `src/mod_${i}.py` : `src/mod_${i}.ts`;
      const rep = auditSqlSourceCode([{ filename, content: noise + vec }]);
      expect(rep.passed).toBe(false);
      expect(rep.blockCount).toBeGreaterThan(0);
    }
    expect(performance.now() - t0).toBeLessThan(2000);
  });
});
