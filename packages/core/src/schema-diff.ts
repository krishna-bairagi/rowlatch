/**
 * RowLatch v1.8.0 — Deterministic Prisma/SQL Schema-Drift & Destructive ORM-Change Auditor (`auditSchemaDiff`).
 *
 * Compares `beforeSchema` vs `afterSchema` (Prisma `schema.prisma` models OR SQL `CREATE TABLE` DDL)
 * to catch silent data-destroying ORM changes made by coding agents BEFORE migration generation:
 *   - `SCHEMA_MODEL_OR_TABLE_DROPPED`: Model/table removed without deprecation waiver
 *   - `SCHEMA_COLUMN_DROPPED_OR_NARROWED`: Field/column removed or type narrowed (e.g. BigInt -> Int, String -> Int)
 *   - `SCHEMA_NULLABLE_TO_REQUIRED_NO_DEFAULT`: Optional field changed to required without `@default` / `DEFAULT`
 *   - `SCHEMA_CASCADE_DELETE_INTRODUCED`: Newly added `onDelete: Cascade` / `ON DELETE CASCADE`
 */

export type SchemaDiffRuleCode =
  | "SCHEMA_MODEL_OR_TABLE_DROPPED"
  | "SCHEMA_COLUMN_DROPPED_OR_NARROWED"
  | "SCHEMA_NULLABLE_TO_REQUIRED_NO_DEFAULT"
  | "SCHEMA_CASCADE_DELETE_INTRODUCED";

export interface SchemaDiffFinding {
  code: SchemaDiffRuleCode;
  severity: "block" | "warn";
  model: string;
  field?: string;
  reason: string;
  remediation: string;
}

export interface SchemaDiffReport {
  schemaVersion: "rowlatch.schema_diff.v1";
  passed: boolean;
  modelsBefore: number;
  modelsAfter: number;
  blockCount: number;
  findings: SchemaDiffFinding[];
}

interface ParsedField {
  name: string;
  type: string;
  nullable: boolean;
  hasDefault: boolean;
  hasCascadeDelete: boolean;
}

interface ParsedModel {
  name: string;
  fields: Map<string, ParsedField>;
}

const NARROWING_PAIRS = new Set([
  "bigint->int",
  "bigint->integer",
  "bigint->smallint",
  "float->int",
  "decimal->int",
  "double->int",
  "string->int",
  "text->int",
  "text->integer",
  "text->varchar",
  "datetime->date",
  "timestamp->date",
  "timestamptz->date",
]);

function parsePrismaModels(schema: string): Map<string, ParsedModel> {
  const models = new Map<string, ParsedModel>();
  const lines = schema.split(/\r?\n/);
  let current: ParsedModel | null = null;

  for (const raw of lines) {
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (!line) continue;
    const modelStart = /^model\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/.exec(line);
    if (modelStart) {
      current = { name: modelStart[1]!, fields: new Map() };
      models.set(current.name, current);
      continue;
    }
    if (current && line.startsWith("}")) {
      current = null;
      continue;
    }
    if (!current || line.startsWith("@@")) continue;

    const fieldMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)(\?|\[])?(.*)$/.exec(line);
    if (!fieldMatch) continue;
    const [, fname, ftype, modifier, rest] = fieldMatch;
    if (!fname || !ftype) continue;
    current.fields.set(fname, {
      name: fname,
      type: ftype.toLowerCase(),
      nullable: modifier === "?",
      hasDefault: /@default\s*\(/i.test(rest ?? "") || /@updatedAt\b/i.test(rest ?? ""),
      hasCascadeDelete: /onDelete\s*:\s*Cascade\b/i.test(rest ?? ""),
    });
  }
  return models;
}

function parseSqlCreateTables(schema: string): Map<string, ParsedModel> {
  const models = new Map<string, ParsedModel>();
  const tableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"?[\w]+"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?\s*\(([\s\S]*?)\)\s*;/gi;
  let m: RegExpExecArray | null;
  while ((m = tableRe.exec(schema)) !== null) {
    const tname = m[1]!;
    const body = m[2]!;
    const model: ParsedModel = { name: tname, fields: new Map() };
    for (const rawLine of body.split(/,\s*\n|,\s*(?=[A-Za-z_"`])/)) {
      const line = rawLine.replace(/--.*$/, "").trim();
      if (!line || /^(?:PRIMARY|FOREIGN|UNIQUE|CONSTRAINT|CHECK)\b/i.test(line)) continue;
      const colMatch = /^"?([A-Za-z_][A-Za-z0-9_]*)"?\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(\d+(?:\s*,\s*\d+)?\))?(.*)$/i.exec(line);
      if (!colMatch) continue;
      const [, cname, ctype, rest] = colMatch;
      if (!cname || !ctype) continue;
      const upperRest = (rest ?? "").toUpperCase();
      model.fields.set(cname, {
        name: cname,
        type: ctype.toLowerCase(),
        nullable: !/\bNOT\s+NULL\b/.test(upperRest) && !/\bPRIMARY\s+KEY\b/.test(upperRest),
        hasDefault: /\bDEFAULT\b/.test(upperRest) || /\bGENERATED\b/.test(upperRest) || /\bSERIAL\b/i.test(ctype),
        hasCascadeDelete: /\bON\s+DELETE\s+CASCADE\b/.test(upperRest),
      });
    }
    models.set(tname, model);
  }
  return models;
}

function parseModelsAuto(schema: string): Map<string, ParsedModel> {
  const prisma = parsePrismaModels(schema);
  if (prisma.size > 0) return prisma;
  return parseSqlCreateTables(schema);
}

export function auditSchemaDiff(beforeSchema: string, afterSchema: string): SchemaDiffReport {
  const before = parseModelsAuto(beforeSchema);
  const after = parseModelsAuto(afterSchema);
  const findings: SchemaDiffFinding[] = [];

  for (const [mName, prevModel] of before) {
    const nextModel = after.get(mName);
    if (!nextModel) {
      findings.push({
        code: "SCHEMA_MODEL_OR_TABLE_DROPPED",
        severity: "block",
        model: mName,
        reason: `Model/table '${mName}' was removed from the schema (causes destructive DROP TABLE on deploy).`,
        remediation: `Use Expand-Contract: stop all application reads/writes to '${mName}' in an earlier release before dropping it.`,
      });
      continue;
    }

    for (const [fName, prevField] of prevModel.fields) {
      const nextField = nextModel.fields.get(fName);
      if (!nextField) {
        findings.push({
          code: "SCHEMA_COLUMN_DROPPED_OR_NARROWED",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Field '${mName}.${fName}' was dropped (causes irreversible column/data loss on migration).`,
          remediation: `Keep '${mName}.${fName}' nullable across one release before removing it in a dedicated contract migration.`,
        });
        continue;
      }

      if (prevField.type !== nextField.type && NARROWING_PAIRS.has(`${prevField.type}->${nextField.type}`)) {
        findings.push({
          code: "SCHEMA_COLUMN_DROPPED_OR_NARROWED",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Field '${mName}.${fName}' narrowed from '${prevField.type}' to '${nextField.type}' (risks truncation/overflow and full table rewrite).`,
          remediation: `Add a new '${nextField.type}' column, backfill safely, dual-write, and switch reads instead of narrowing in place.`,
        });
      }

      if (prevField.nullable && !nextField.nullable && !nextField.hasDefault) {
        findings.push({
          code: "SCHEMA_NULLABLE_TO_REQUIRED_NO_DEFAULT",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Field '${mName}.${fName}' changed from nullable to NOT NULL without a default value (fails on existing NULL rows and locks table).`,
          remediation: `Backfill existing NULL values and add a default value (or validate a NOT VALID CHECK constraint) before enforcing NOT NULL.`,
        });
      }

      if (!prevField.hasCascadeDelete && nextField.hasCascadeDelete) {
        findings.push({
          code: "SCHEMA_CASCADE_DELETE_INTRODUCED",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Field '${mName}.${fName}' newly introduced ON DELETE CASCADE (amplifies parent delete blast radius).`,
          remediation: "Prefer explicit application-level soft-delete/tombstoning or ON DELETE RESTRICT unless cascade wipe is reviewed.",
        });
      }
    }

    // Also check newly added fields for un-defaulted required columns or new CASCADE delete
    for (const [fName, nextField] of nextModel.fields) {
      if (prevModel.fields.has(fName)) continue;
      if (!nextField.nullable && !nextField.hasDefault && !/^(?:id|createdat|updatedat)$/i.test(fName)) {
        findings.push({
          code: "SCHEMA_NULLABLE_TO_REQUIRED_NO_DEFAULT",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Newly added required field '${mName}.${fName}' has no default value (breaks non-empty production tables on migration).`,
          remediation: `Make '${mName}.${fName}' nullable first or provide an explicit @default / DEFAULT value.`,
        });
      }
      if (nextField.hasCascadeDelete) {
        findings.push({
          code: "SCHEMA_CASCADE_DELETE_INTRODUCED",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Newly added relation '${mName}.${fName}' introduces ON DELETE CASCADE.`,
          remediation: "Prefer ON DELETE RESTRICT / SET NULL unless destructive cascade deletion is explicitly approved.",
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "rowlatch.schema_diff.v1",
    passed: blockCount === 0,
    modelsBefore: before.size,
    modelsAfter: after.size,
    blockCount,
    findings,
  };
}

export function buildSchemaDiffSarif(report: SchemaDiffReport, artifactUri = "prisma/schema.prisma", version = "1.8.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ROWLATCH.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `RowLatch schema drift rule: ${f.code}` },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RowLatch Schema-Drift Auditor",
            version,
            informationUri: "https://github.com/krishna-bairagi/rowlatch",
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `ROWLATCH.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.reason} ${f.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        })),
      },
    ],
  };
}
