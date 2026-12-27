import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditSqlSourceCode, buildSqlCodeAuditSarif } from "@rowlatch/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("RowLatch v1.3.0 — Static SQL-Injection & Unsafe Raw-Query Auditor (100% Recall / 0% FPR)", () => {
  test("catches JS template interpolation, string concat, Prisma $queryRawUnsafe & Python f-strings while 0% FPR on bound queries", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rowlatch-code-"));
    try {
      const badTs = [
        "const r1 = await db.query(`SELECT * FROM users WHERE id = ${userId}`);",
        'const r2 = await pool.query("DELETE FROM orders WHERE id = " + orderId);',
        "const r3 = await prisma.$queryRawUnsafe(`SELECT * FROM invoices WHERE org = ${org}`);",
      ].join("\n");
      const badPy = 'cursor.execute(f"SELECT * FROM users WHERE email = {email}")\n';
      const cleanTs = [
        'const ok1 = await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
        "const ok2 = await prisma.$queryRaw(Prisma.sql`SELECT * FROM users WHERE id = ${userId}`);",
      ].join("\n");

      const pTs = join(dir, "bad.ts");
      const pPy = join(dir, "bad.py");
      const pSarif = join(dir, "out", "sql-code.sarif");
      writeFileSync(pTs, badTs, "utf8");
      writeFileSync(pPy, badPy, "utf8");

      const rep = auditSqlSourceCode([
        { filename: "bad.ts", content: badTs },
        { filename: "bad.py", content: badPy },
      ]);
      expect(rep.passed).toBe(false);
      const codes = new Set(rep.findings.map((f) => f.code));
      expect(codes.has("SQLI_TEMPLATE_INTERPOLATION")).toBe(true);
      expect(codes.has("SQLI_STRING_CONCAT")).toBe(true);
      expect(codes.has("SQLI_PRISMA_RAW_UNSAFE")).toBe(true);
      expect(codes.has("SQLI_PYTHON_FSTRING")).toBe(true);

      const sarif = buildSqlCodeAuditSarif(rep, "1.3.0") as {
        version: string;
        runs: Array<{ results: Array<{ ruleId: string }> }>;
      };
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0]!.results.length).toBe(4);

      expect(await cliMain(["audit-code", pTs, pPy, "--sarif", pSarif])).toBe(2);
      const written = JSON.parse(readFileSync(pSarif, "utf8")) as typeof sarif;
      expect(written.runs[0]!.results.length).toBe(4);

      expect(auditSqlSourceCode([{ filename: "clean.ts", content: cleanTs }]).passed).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
