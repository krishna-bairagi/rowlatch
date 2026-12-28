import { describe, expect, test } from "bun:test";
import { auditSchemaDiff } from "@rowlatch/core";

describe("RowLatch v1.9.0 — 4th Red-Team Audit Regressions on Schema-Drift Auditor (P0-RL-1..5, P1-RL-1)", () => {
  test("closes P0-RL-1..5 & P1-RL-1: 0 ReDoS on 6000x CREATE TABLE, MySQL backticks, table-level FK CASCADE, new-table CASCADE, VARCHAR narrowing, Prisma URL default & list back-relations", () => {
    // P0-RL-1: Zero O(n²) ReDoS on 6,000 unclosed CREATE TABLE statements!
    const t0 = performance.now();
    auditSchemaDiff("CREATE TABLE t (".repeat(6000), "");
    expect(performance.now() - t0).toBeLessThan(150);

    // P0-RL-1: MySQL backtick identifiers + dropped column
    const rMysql = auditSchemaDiff(
      "CREATE TABLE `users` (`id` INT PRIMARY KEY, `email` TEXT NOT NULL)",
      "CREATE TABLE `users` (`id` INT PRIMARY KEY)"
    );
    expect(rMysql.passed).toBe(false);
    expect(rMysql.findings.some((f) => f.code === "SCHEMA_COLUMN_DROPPED_OR_NARROWED" && f.field === "email")).toBe(true);

    // P0-RL-2 & P0-RL-4: Table-level FOREIGN KEY ... ON DELETE CASCADE + VARCHAR(255)->VARCHAR(10) narrowing
    const rFkAndNarrow = auditSchemaDiff(
      "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT NOT NULL, bio VARCHAR(255));",
      "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT NOT NULL, bio VARCHAR(10), CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);"
    );
    expect(rFkAndNarrow.passed).toBe(false);
    expect(rFkAndNarrow.findings.some((f) => f.code === "SCHEMA_COLUMN_DROPPED_OR_NARROWED" && f.field === "bio")).toBe(true);
    expect(rFkAndNarrow.findings.some((f) => f.code === "SCHEMA_CASCADE_DELETE_INTRODUCED")).toBe(true);

    // P0-RL-3: Brand-new model introducing onDelete: Cascade MUST be caught!
    const rNewModel = auditSchemaDiff(
      "model User { id Int @id }",
      "model User { id Int @id }\nmodel AuditLog { id Int @id\n userId Int\n user User @relation(fields: [userId], references: [id], onDelete: Cascade) }"
    );
    expect(rNewModel.passed).toBe(false);
    expect(rNewModel.findings.some((f) => f.code === "SCHEMA_CASCADE_DELETE_INTRODUCED" && f.model === "AuditLog")).toBe(true);

    // P0-RL-5: Prisma @default("https://example.com") before @relation(..., onDelete: Cascade) MUST NOT truncate at `//`!
    const rUrlComment = auditSchemaDiff(
      'model Item { id Int @id\n url String @default("https://example.com") }',
      'model Item { id Int @id\n url String @default("https://example.com") @relation(fields: [id], references: [id], onDelete: Cascade) }'
    );
    expect(rUrlComment.passed).toBe(false);
    expect(rUrlComment.findings.some((f) => f.code === "SCHEMA_CASCADE_DELETE_INTRODUCED")).toBe(true);

    // P1-RL-1: Adding Prisma virtual back-relation `posts Post[]` MUST have 0% FPR!
    const rCleanBackRel = auditSchemaDiff(
      "model User { id Int @id }",
      "model User { id Int @id\n posts Post[] }"
    );
    expect(rCleanBackRel.passed).toBe(true);
  });
});
