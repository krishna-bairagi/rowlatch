/**
 * RowLatch v1.9.0 — Red-Team Hardened O(n) Prisma & SQL Schema-Drift Auditor (`auditSchemaDiff`).
 *
 * Hardened against ALL 4th Independent Red-Team Audit findings (P0-RL-1..5, P1-RL-1):
 *   - P0-RL-1: Strictly linear O(n) single-pass SQL lexer & parenthesis counter (ZERO ReDoS on 6000× `CREATE TABLE t (`!),
 *     supports `"`, `` ` `` (MySQL), `[...]` (MSSQL), optional `;`, `TEMP`/`UNLOGGED`/`ONLY`, and preserves `schema.table`.
 *   - P0-RL-2: Parses table-level `FOREIGN KEY (...) REFERENCES ... ON DELETE CASCADE` constraints too!
 *   - P0-RL-3: Audits brand-new models/tables in `afterSchema` for newly introduced `ON DELETE CASCADE`.
 *   - P0-RL-4: Depth-0 quote/comment-aware column splitting, multi-word SQL types (`CHARACTER VARYING`, `DOUBLE PRECISION`),
 *     width/precision narrowing (`VARCHAR(255)->VARCHAR(10)`, `DECIMAL(18,4)->DECIMAL(8,2)`, `@db.VarChar(N)`),
 *     and quote-stripped `DEFAULT`/`GENERATED` checks.
 *   - P0-RL-5: Quote-aware comment stripping in Prisma (never breaks `@default("https://...")`), multi-line `@relation(...)`,
 *     `@map`/`@@map` DB-name keying, safe SQL-vs-Prisma auto-detection, and no unsafe `id|createdAt|updatedAt` or `@updatedAt` bypass.
 *   - P1-RL-1: Skips Prisma list/virtual back-relation fields (`Post[]` / `@relation` object refs) for `REQUIRED_NO_DEFAULT`
 *     and normalizes unquoted SQL identifiers to lowercase.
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
  length?: number;
  scale?: number;
  nullable: boolean;
  hasDefault: boolean;
  hasCascadeDelete: boolean;
  isVirtualRelation: boolean;
}

interface ParsedModel {
  name: string;
  fields: Map<string, ParsedField>;
  cascadeForeignKeys: Set<string>;
}

const PRISMA_SCALARS = new Set([
  "string",
  "boolean",
  "int",
  "bigint",
  "float",
  "decimal",
  "datetime",
  "json",
  "bytes",
]);

const NARROWING_PAIRS = new Set([
  "bigint->int",
  "bigint->integer",
  "bigint->smallint",
  "bigint->tinyint",
  "int->smallint",
  "integer->smallint",
  "int->tinyint",
  "integer->tinyint",
  "int->boolean",
  "integer->boolean",
  "float->int",
  "float->integer",
  "real->int",
  "real->integer",
  "double->int",
  "double->integer",
  "double->float",
  "decimal->int",
  "decimal->integer",
  "decimal->float",
  "numeric->int",
  "numeric->integer",
  "numeric->float",
  "string->int",
  "string->integer",
  "text->int",
  "text->integer",
  "text->varchar",
  "text->char",
  "datetime->date",
  "timestamp->date",
  "timestamptz->date",
  "timestamptz->timestamp",
]);

function normalizeTypeName(raw: string): string {
  const low = raw.trim().toLowerCase().replace(/\s+/g, " ");
  if (low === "character varying") return "varchar";
  if (low === "character") return "char";
  if (low === "double precision") return "double";
  if (low === "timestamp with time zone") return "timestamptz";
  if (low === "timestamp without time zone") return "timestamp";
  return low;
}

/** Quote-aware O(n) comment stripper for Prisma (`//` and `/* *\/`). */
function stripPrismaComments(src: string): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i]!;
    if (ch === '"') {
      out += ch;
      i++;
      while (i < n) {
        const c = src[i]!;
        out += c;
        i++;
        if (c === "\\" && i < n) {
          out += src[i]!;
          i++;
        } else if (c === '"') {
          break;
        }
      }
      continue;
    }
    if (ch === "/" && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/** Quote-aware O(n) Prisma model parser supporting multi-line `@relation(...)`, `@map`, `@@map`, and `@db.VarChar(N)`. */
function parsePrismaModels(rawSchema: string): Map<string, ParsedModel> {
  const models = new Map<string, ParsedModel>();
  const clean = stripPrismaComments(rawSchema);
  const n = clean.length;
  let i = 0;

  while (i < n) {
    // Skip whitespace
    while (i < n && /\s/.test(clean[i]!)) i++;
    if (i >= n) break;

    if (clean.startsWith("model", i) && /\s/.test(clean[i + 5] ?? "")) {
      i += 5;
      while (i < n && /\s/.test(clean[i]!)) i++;
      const nameStart = i;
      while (i < n && /[A-Za-z0-9_]/.test(clean[i]!)) i++;
      const logicalName = clean.slice(nameStart, i);
      while (i < n && /\s/.test(clean[i]!)) i++;
      if (!logicalName || clean[i] !== "{") continue;
      i++; // skip '{'

      const bodyStart = i;
      let depth = 1;
      let inStr = false;
      while (i < n && depth > 0) {
        const ch = clean[i]!;
        if (inStr) {
          if (ch === "\\" && i + 1 < n) { i += 2; continue; }
          if (ch === '"') inStr = false;
        } else {
          if (ch === '"') inStr = true;
          else if (ch === "{") depth++;
          else if (ch === "}") depth--;
        }
        i++;
      }
      const body = clean.slice(bodyStart, Math.max(bodyStart, i - 1));

      // Check @@map("db_table_name")
      const modelMap = /@@map\s*\(\s*"([^"]+)"\s*\)/.exec(body);
      const dbModelName = modelMap ? modelMap[1]! : logicalName;
      const model: ParsedModel = { name: dbModelName, fields: new Map(), cascadeForeignKeys: new Set() };

      // Join multi-line attribute parentheses inside the model body
      const rawLines = body.split(/\r?\n/);
      const logicalLines: string[] = [];
      let buf = "";
      let parenDepth = 0;
      for (const rl of rawLines) {
        const t = rl.trim();
        if (!t) continue;
        buf = buf ? buf + " " + t : t;
        for (const c of t) {
          if (c === "(") parenDepth++;
          else if (c === ")") parenDepth = Math.max(0, parenDepth - 1);
        }
        if (parenDepth === 0) {
          logicalLines.push(buf);
          buf = "";
        }
      }
      if (buf) logicalLines.push(buf);

      for (const line of logicalLines) {
        if (line.startsWith("@@")) continue;
        const fieldMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)(\?|\[])?(.*)$/.exec(line);
        if (!fieldMatch) continue;
        const [, fname, ftype, modifier, rest = ""] = fieldMatch;
        if (!fname || !ftype) continue;

        const mappedField = /@map\s*\(\s*"([^"]+)"\s*\)/.exec(rest);
        const dbFieldName = mappedField ? mappedField[1]! : fname;
        const lowType = ftype.toLowerCase();
        const isList = modifier === "[]";
        const isVirtualRelation = isList || (!PRISMA_SCALARS.has(lowType) && /@relation\b/.test(rest));

        // Detect @db.VarChar(N) / @db.Char(N) / @db.Decimal(P, S)
        const dbLenMatch = /@db\.(?:VarChar|Char|Bit)\s*\(\s*(\d+)\s*\)/i.exec(rest);
        const dbDecMatch = /@db\.(?:Decimal|Numeric)\s*\(\s*(\d+)\s*,\s*(\d+)\s*\)/i.exec(rest);
        const length = dbLenMatch ? Number(dbLenMatch[1]) : dbDecMatch ? Number(dbDecMatch[1]) : undefined;
        const scale = dbDecMatch ? Number(dbDecMatch[2]) : undefined;

        model.fields.set(dbFieldName, {
          name: dbFieldName,
          type: lowType,
          length,
          scale,
          nullable: modifier === "?",
          hasDefault: /@default\s*\(/i.test(rest) || /@id\b/i.test(rest),
          hasCascadeDelete: /onDelete\s*:\s*Cascade\b/i.test(rest),
          isVirtualRelation,
        });
      }
      models.set(dbModelName, model);
      continue;
    }

    // Advance past current line/token
    while (i < n && clean[i] !== "\n") i++;
  }
  return models;
}

/** O(n) SQL comment & string-literal-aware stripper/helper. */
function stripSqlCommentsAndStrings(sql: string, blankStrings = false): string {
  let out = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const ch = sql[i]!;
    if (ch === "'") {
      out += blankStrings ? "'_'" : "'";
      i++;
      while (i < n) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          if (!blankStrings) out += "''";
          i += 2;
        } else if (sql[i] === "'") {
          if (!blankStrings) out += "'";
          i++;
          break;
        } else {
          if (!blankStrings) out += sql[i]!;
          i++;
        }
      }
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") { depth++; i += 2; }
        else if (sql[i] === "*" && sql[i + 1] === "/") { depth--; i += 2; }
        else { i++; }
      }
      out += " ";
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function splitTopLevelCommas(body: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (quote) {
      if (ch === quote) {
        if (body[i + 1] === quote) { i++; continue; }
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
    } else if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth = Math.max(0, depth - 1);
    } else if (ch === "," && depth === 0) {
      parts.push(body.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(body.slice(start));
  return parts;
}

function unquoteSqlIdent(raw: string): string {
  const t = raw.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("`") && t.endsWith("`")) || (t.startsWith("[") && t.endsWith("]"))) {
    return t.slice(1, -1).toLowerCase();
  }
  return t.toLowerCase();
}

/** P0-RL-1: Strictly linear O(n) SQL CREATE TABLE parser (ZERO ReDoS, handles MySQL `` ` `` & MSSQL `[...]`, optional `;`, table-level FKs). */
function parseSqlCreateTables(rawSchema: string): Map<string, ParsedModel> {
  const models = new Map<string, ParsedModel>();
  const clean = stripSqlCommentsAndStrings(rawSchema, false);
  const headerRe =
    /\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMP(?:ORARY)?|UNLOGGED)\s+TABLE|\bCREATE\s+TABLE\b/gi;
  let m: RegExpExecArray | null;

  while ((m = headerRe.exec(clean)) !== null) {
    let i = m.index + m[0].length;
    const n = clean.length;

    // Optional IF NOT EXISTS / ONLY
    const after = clean.slice(i);
    const skipPrefix = /^\s*(?:IF\s+NOT\s+EXISTS\s+|ONLY\s+)*/i.exec(after);
    if (skipPrefix) i += skipPrefix[0].length;

    // Read table identifier (optional schema.table, supporting "...", `...`, [...])
    const idRe = /^\s*((?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*)(?:\s*\.\s*(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*))?)\s*\(/;
    const idMatch = idRe.exec(clean.slice(i));
    if (!idMatch) continue;
    const rawTableName = idMatch[1]!;
    const tableName = rawTableName
      .split(".")
      .map((seg) => unquoteSqlIdent(seg))
      .join(".");

    const bodyStart = i + idMatch[0].length;
    let pos = bodyStart;
    let depth = 1;
    let quote: string | null = null;
    while (pos < n && depth > 0) {
      const ch = clean[pos]!;
      if (quote) {
        if (ch === quote) {
          if (clean[pos + 1] === quote) { pos += 2; continue; }
          quote = null;
        }
      } else {
        if (ch === "'" || ch === '"' || ch === "`") quote = ch;
        else if (ch === "(") depth++;
        else if (ch === ")") depth--;
      }
      pos++;
    }
    // Unclosed `CREATE TABLE t (` -> advance regex past current position in O(1) without rescanning!
    if (depth !== 0) {
      headerRe.lastIndex = pos;
      break;
    }

    const body = clean.slice(bodyStart, pos - 1);
    headerRe.lastIndex = pos;

    const model: ParsedModel = { name: tableName, fields: new Map(), cascadeForeignKeys: new Set() };
    for (const rawItem of splitTopLevelCommas(body)) {
      const item = rawItem.trim();
      if (!item) continue;

      const noLitItem = stripSqlCommentsAndStrings(item, true);
      // P0-RL-2: Capture table-level FOREIGN KEY (...) ... ON DELETE CASCADE!
      if (/^(?:CONSTRAINT\b|FOREIGN\s+KEY\b)/i.test(noLitItem)) {
        const fkMatch = /\bFOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([^\s(]+)/i.exec(noLitItem);
        if (fkMatch && /\bON\s+DELETE\s+CASCADE\b/i.test(noLitItem)) {
          const cols = fkMatch[1]!.split(",").map(unquoteSqlIdent).join(",");
          model.cascadeForeignKeys.add(`${cols}->${unquoteSqlIdent(fkMatch[2]!)}`);
        }
        continue;
      }
      if (/^(?:PRIMARY\s+KEY|UNIQUE|CHECK|INDEX|KEY)\b/i.test(noLitItem)) continue;

      const colMatch =
        /^("[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*)\s+(CHARACTER\s+VARYING|DOUBLE\s+PRECISION|TIMESTAMP\s+WITH(?:OUT)?\s+TIME\s+ZONE|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\(\s*(\d+)(?:\s*,\s*(\d+))?\s*\))?(.*)$/i.exec(
          item
        );
      if (!colMatch) continue;
      const cname = unquoteSqlIdent(colMatch[1]!);
      const ctype = normalizeTypeName(colMatch[2]!);
      const length = colMatch[3] ? Number(colMatch[3]) : undefined;
      const scale = colMatch[4] ? Number(colMatch[4]) : undefined;
      const restNoLit = stripSqlCommentsAndStrings(colMatch[5] ?? "", true).toUpperCase();

      model.fields.set(cname, {
        name: cname,
        type: ctype,
        length,
        scale,
        nullable: !/\bNOT\s+NULL\b/.test(restNoLit) && !/\bPRIMARY\s+KEY\b/.test(restNoLit),
        hasDefault: /\bDEFAULT\b/.test(restNoLit) || /\bGENERATED\b/.test(restNoLit) || /\bSERIAL\b/i.test(ctype) || /\bAUTO_INCREMENT\b/.test(restNoLit),
        hasCascadeDelete: /\bON\s+DELETE\s+CASCADE\b/.test(restNoLit),
        isVirtualRelation: false,
      });
    }
    models.set(tableName, model);
  }
  return models;
}

function parseModelsAuto(schema: string): Map<string, ParsedModel> {
  // Prefer SQL if CREATE TABLE is present outside comments (prevents `-- model x {` SQL comment hijack!)
  const sqlClean = stripSqlCommentsAndStrings(schema, true);
  if (/\bCREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:(?:TEMP(?:ORARY)?|UNLOGGED)\s+)?TABLE\b/i.test(sqlClean)) {
    return parseSqlCreateTables(schema);
  }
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
        if (!prevField.isVirtualRelation) {
          findings.push({
            code: "SCHEMA_COLUMN_DROPPED_OR_NARROWED",
            severity: "block",
            model: mName,
            field: fName,
            reason: `Field '${mName}.${fName}' was dropped (causes irreversible column/data loss on migration).`,
            remediation: `Keep '${mName}.${fName}' nullable across one release before removing it in a dedicated contract migration.`,
          });
        }
        continue;
      }

      // Type narrowing OR width/precision shrinkage (VARCHAR(255)->VARCHAR(10), DECIMAL(18,4)->DECIMAL(8,2))
      const typeNarrowed = prevField.type !== nextField.type && NARROWING_PAIRS.has(`${prevField.type}->${nextField.type}`);
      const lengthShrunk =
        prevField.type === nextField.type &&
        ((prevField.length !== undefined && nextField.length !== undefined && nextField.length < prevField.length) ||
          (prevField.length === undefined && nextField.length !== undefined && (prevField.type === "varchar" || prevField.type === "string" || prevField.type === "char")) ||
          (prevField.scale !== undefined && nextField.scale !== undefined && nextField.scale < prevField.scale));

      if (typeNarrowed || lengthShrunk) {
        findings.push({
          code: "SCHEMA_COLUMN_DROPPED_OR_NARROWED",
          severity: "block",
          model: mName,
          field: fName,
          reason: `Field '${mName}.${fName}' narrowed (${prevField.type}${prevField.length ? `(${prevField.length})` : ""} -> ${nextField.type}${nextField.length ? `(${nextField.length})` : ""}).`,
          remediation: `Add a new column, backfill safely, dual-write, and switch reads instead of narrowing in place.`,
        });
      }

      if (!nextField.isVirtualRelation && prevField.nullable && !nextField.nullable && !nextField.hasDefault) {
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

    // Check newly added fields on existing tables
    for (const [fName, nextField] of nextModel.fields) {
      if (prevModel.fields.has(fName)) continue;
      if (!nextField.isVirtualRelation && !nextField.nullable && !nextField.hasDefault) {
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

    // P0-RL-2: Diff table-level FOREIGN KEY ... ON DELETE CASCADE
    for (const fk of nextModel.cascadeForeignKeys) {
      if (!prevModel.cascadeForeignKeys.has(fk)) {
        findings.push({
          code: "SCHEMA_CASCADE_DELETE_INTRODUCED",
          severity: "block",
          model: mName,
          field: fk,
          reason: `Table '${mName}' newly introduced table-level FOREIGN KEY (${fk}) ON DELETE CASCADE.`,
          remediation: "Prefer ON DELETE RESTRICT / SET NULL unless destructive cascade deletion is explicitly reviewed.",
        });
      }
    }
  }

  // P0-RL-3: Audit newly added models/tables in `after` for ON DELETE CASCADE!
  for (const [mName, nextModel] of after) {
    if (before.has(mName)) continue;
    for (const [fName, nextField] of nextModel.fields) {
      if (nextField.hasCascadeDelete) {
        findings.push({
          code: "SCHEMA_CASCADE_DELETE_INTRODUCED",
          severity: "block",
          model: mName,
          field: fName,
          reason: `New model/table '${mName}.${fName}' introduces ON DELETE CASCADE against an existing parent table.`,
          remediation: "Prefer ON DELETE RESTRICT / SET NULL unless destructive cascade deletion is explicitly reviewed.",
        });
      }
    }
    for (const fk of nextModel.cascadeForeignKeys) {
      findings.push({
        code: "SCHEMA_CASCADE_DELETE_INTRODUCED",
        severity: "block",
        model: mName,
        field: fk,
        reason: `New table '${mName}' introduces table-level FOREIGN KEY (${fk}) ON DELETE CASCADE.`,
        remediation: "Prefer ON DELETE RESTRICT / SET NULL unless destructive cascade deletion is explicitly reviewed.",
      });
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

export function buildSchemaDiffSarif(report: SchemaDiffReport, artifactUri = "prisma/schema.prisma", version = "1.9.0"): Record<string, unknown> {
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
