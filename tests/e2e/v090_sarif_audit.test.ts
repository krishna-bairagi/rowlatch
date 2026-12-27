import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  auditMigrationSequence,
  auditTenantIsolation,
  buildMigrationAuditSarif,
  buildRlsAuditSarif,
} from "@rowlatch/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("RowLatch v0.9.0 — SARIF 2.1.0 Code Scanning Output for Migration Lint & RLS Audits", () => {
  test("`rowlatch migrate-lint --sarif` and `rowlatch rls-audit --sarif` emit valid OASIS SARIF 2.1.0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rowlatch-sarif-"));
    try {
      const migPath = join(dir, "001_bad.sql");
      const rlsPath = join(dir, "rls_bad.sql");
      const migSarifPath = join(dir, "out", "migrate.sarif");
      const rlsSarifPath = join(dir, "out", "rls.sarif");

      const migSql = "CREATE INDEX idx_u ON users(email); ALTER TABLE users DROP COLUMN ssn;";
      const rlsSql = "ALTER TABLE users DISABLE ROW LEVEL SECURITY; SELECT * FROM users;";
      writeFileSync(migPath, migSql, "utf8");
      writeFileSync(rlsPath, rlsSql, "utf8");

      const migSarif = buildMigrationAuditSarif(auditMigrationSequence([{ filename: "001_bad.sql", sql: migSql }]), "0.9.0") as {
        version: string;
        runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
      };
      expect(migSarif.version).toBe("2.1.0");
      expect(migSarif.runs[0]!.results.some((r) => r.ruleId === "ROWLATCH.MIG_NON_CONCURRENT_INDEX")).toBe(true);

      const rlsSarif = buildRlsAuditSarif(auditTenantIsolation(rlsSql), "rls_bad.sql", "0.9.0") as typeof migSarif;
      expect(rlsSarif.version).toBe("2.1.0");
      expect(rlsSarif.runs[0]!.results.some((r) => r.ruleId === "ROWLATCH.RLS_DISABLED_OR_DROPPED")).toBe(true);

      const c1 = await cliMain(["migrate-lint", migPath, "--sarif", migSarifPath]);
      const c2 = await cliMain(["rls-audit", rlsPath, "--sarif", rlsSarifPath]);
      expect(c1).toBe(2);
      expect(c2).toBe(2);

      const w1 = JSON.parse(readFileSync(migSarifPath, "utf8")) as typeof migSarif;
      const w2 = JSON.parse(readFileSync(rlsSarifPath, "utf8")) as typeof migSarif;
      expect(w1.runs[0]!.results.length).toBeGreaterThanOrEqual(2);
      expect(w2.runs[0]!.results.length).toBeGreaterThanOrEqual(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
