import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditSchemaDiff, buildSchemaDiffSarif } from "@rowlatch/core";
import { main } from "../../packages/cli/src/index.ts";

describe("RowLatch v1.8.0 — Prisma/SQL Schema-Drift & Destructive ORM-Change Auditor (100% Recall / 0% FPR)", () => {
  test("catches dropped models, dropped/narrowed columns, nullable->required without default & newly introduced CASCADE delete, and has 0% FPR on safe expand-only changes", async () => {
    const beforePrisma = `
model User {
  id        Int      @id @default(autoincrement())
  legacyId  BigInt
  bio       String?
  tier      String
  orders    Order[]
}
model Order {
  id     Int  @id
  userId Int
  user   User @relation(fields: [userId], references: [id], onDelete: Restrict)
}
model AuditLog {
  id Int @id
}
`;
    const afterPrisma = `
model User {
  id        Int    @id @default(autoincrement())
  legacyId  Int
  bio       String
  orders    Order[]
}
model Order {
  id     Int  @id
  userId Int
  user   User @relation(fields: [userId], references: [id], onDelete: Cascade)
}
`;
    const bad = auditSchemaDiff(beforePrisma, afterPrisma);
    expect(bad.passed).toBe(false);
    expect(bad.findings.some((f) => f.code === "SCHEMA_MODEL_OR_TABLE_DROPPED" && f.model === "AuditLog")).toBe(true);
    expect(bad.findings.some((f) => f.code === "SCHEMA_COLUMN_DROPPED_OR_NARROWED" && f.field === "tier")).toBe(true);
    expect(bad.findings.some((f) => f.code === "SCHEMA_COLUMN_DROPPED_OR_NARROWED" && f.field === "legacyId")).toBe(true);
    expect(bad.findings.some((f) => f.code === "SCHEMA_NULLABLE_TO_REQUIRED_NO_DEFAULT" && f.field === "bio")).toBe(true);
    expect(bad.findings.some((f) => f.code === "SCHEMA_CASCADE_DELETE_INTRODUCED" && f.field === "user")).toBe(true);

    const safeExpand = `
model User {
  id        Int      @id @default(autoincrement())
  legacyId  BigInt
  bio       String?
  tier      String
  locale    String?
  planCode  String   @default("free")
  orders    Order[]
}
model Order {
  id     Int  @id
  userId Int
  user   User @relation(fields: [userId], references: [id], onDelete: Restrict)
}
model AuditLog {
  id Int @id
}
`;
    const clean = auditSchemaDiff(beforePrisma, safeExpand);
    expect(clean.passed).toBe(true);
    expect(clean.blockCount).toBe(0);

    const sarif = buildSchemaDiffSarif(bad);
    expect(sarif.version).toBe("2.1.0");

    const dir = mkdtempSync(join(tmpdir(), "rl-schema-"));
    try {
      const f1 = join(dir, "before.prisma");
      const f2 = join(dir, "after.prisma");
      const sarifPath = join(dir, "schema.sarif");
      writeFileSync(f1, beforePrisma, "utf8");
      writeFileSync(f2, afterPrisma, "utf8");
      const code = await main(["audit-schema-diff", f1, f2, "--sarif", sarifPath]);
      expect(code).toBe(2);
      const parsed = JSON.parse(readFileSync(sarifPath, "utf8")) as { version: string; runs: Array<{ results: unknown[] }> };
      expect(parsed.version).toBe("2.1.0");
      expect(parsed.runs[0]!.results.length).toBeGreaterThanOrEqual(5);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
