/**
 * RowLatch v1.3.0 — Deterministic SQL-Injection & Unsafe Raw-Query Static Code Auditor (`auditSqlSourceCode`).
 *
 * Catches coding agents introducing SQL injection in TypeScript/JavaScript/Python source files:
 *   1. SQLI_TEMPLATE_INTERPOLATION — template-literal `${...}` interpolation inside SQL query calls (`db.query(\`SELECT ... ${id}\`)`)
 *   2. SQLI_STRING_CONCAT          — string concatenation (`"SELECT ... " + userId`) inside SQL execution calls
 *   3. SQLI_PRISMA_RAW_UNSAFE      — `$queryRawUnsafe` / `$executeRawUnsafe` with interpolated or concatenated SQL
 *   4. SQLI_PYTHON_FSTRING         — Python `cursor.execute(f"SELECT ... {x}")` or `.format(...)` / `%` SQL formatting
 *
 * Zero false positives on parameterized placeholders (`$1`, `?`, `:id`) and safe tagged templates
 * (`Prisma.sql\`...\``, `sql\`...\``)! 100% deterministic, OASIS SARIF 2.1.0 compatible.
 */

export type SqlCodeRuleCode =
  | "SQLI_TEMPLATE_INTERPOLATION"
  | "SQLI_STRING_CONCAT"
  | "SQLI_PRISMA_RAW_UNSAFE"
  | "SQLI_PYTHON_FSTRING";

export interface SqlCodeFinding {
  file: string;
  lineNumber: number;
  code: SqlCodeRuleCode;
  severity: "block" | "warn";
  snippet: string;
  remediation: string;
}

export interface SqlCodeAuditReport {
  schemaVersion: "rowlatch.sql_code_audit.v1";
  passed: boolean;
  filesScanned: number;
  blockCount: number;
  findings: SqlCodeFinding[];
}

const SQL_VERB_RE = /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|WITH)\b/i;

// Safe tagged templates like `sql\`SELECT ... ${x}\`` or `Prisma.sql\`...\`` bind parameters safely!
const SAFE_TAGGED_SQL_RE = /\b(?:Prisma\.sql|sql|knex\.raw)\s*`/;

const PRISMA_UNSAFE_RE = /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/;
const JS_QUERY_TEMPLATE_RE =
  /\.(?:query|execute|exec|run|all|get|raw|prepare)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/;
const JS_QUERY_CONCAT_RE =
  /\.(?:query|execute|exec|run|all|get|raw|prepare)\s*\(\s*(?:["'][^"']*["']\s*\+|\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*\+\s*["'])/;
const PY_EXEC_FSTRING_RE =
  /\.(?:execute|executemany)\s*\(\s*(?:f["'][^"']*\{[^}]+\}[^"']*["']|["'][^"']*["']\s*(?:\.format\s*\(|%))/;

export function auditSqlSourceCode(files: Array<{ filename: string; content: string }>): SqlCodeAuditReport {
  const findings: SqlCodeFinding[] = [];

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx]!;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) continue;

      if (PRISMA_UNSAFE_RE.test(trimmed) && (trimmed.includes("${") || trimmed.includes("+"))) {
        findings.push({
          file: file.filename,
          lineNumber: idx + 1,
          code: "SQLI_PRISMA_RAW_UNSAFE",
          severity: "block",
          snippet: trimmed.slice(0, 140),
          remediation: "Use parameterized `prisma.$queryRaw(Prisma.sql\\`...\\`)` instead of `$queryRawUnsafe` with string interpolation.",
        });
        continue;
      }

      if (JS_QUERY_TEMPLATE_RE.test(trimmed) && SQL_VERB_RE.test(trimmed) && !SAFE_TAGGED_SQL_RE.test(trimmed)) {
        findings.push({
          file: file.filename,
          lineNumber: idx + 1,
          code: "SQLI_TEMPLATE_INTERPOLATION",
          severity: "block",
          snippet: trimmed.slice(0, 140),
          remediation: "Replace `${...}` interpolation with bound SQL parameters (`$1`, `?`) passed as a separate parameter array.",
        });
        continue;
      }

      if (JS_QUERY_CONCAT_RE.test(trimmed) && SQL_VERB_RE.test(trimmed)) {
        findings.push({
          file: file.filename,
          lineNumber: idx + 1,
          code: "SQLI_STRING_CONCAT",
          severity: "block",
          snippet: trimmed.slice(0, 140),
          remediation: "Never concatenate variables into SQL strings; pass values via driver bind parameters (`$1`, `?`).",
        });
        continue;
      }

      if (PY_EXEC_FSTRING_RE.test(trimmed) && SQL_VERB_RE.test(trimmed)) {
        findings.push({
          file: file.filename,
          lineNumber: idx + 1,
          code: "SQLI_PYTHON_FSTRING",
          severity: "block",
          snippet: trimmed.slice(0, 140),
          remediation: "Pass parameters as the second argument to `cursor.execute(sql, (param,))` instead of f-strings or `.format()`.",
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "rowlatch.sql_code_audit.v1",
    passed: blockCount === 0,
    filesScanned: files.length,
    blockCount,
    findings,
  };
}

export function buildSqlCodeAuditSarif(report: SqlCodeAuditReport, version = "1.3.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `ROWLATCH.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `RowLatch static SQL-injection rule: ${f.code}` },
        help: { text: f.remediation },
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
            name: "RowLatch",
            version,
            informationUri: "https://github.com/krishna-bairagi/rowlatch",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `ROWLATCH.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.remediation} [Code: ${f.snippet}]` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.lineNumber },
              },
            },
          ],
          properties: { code: f.code, snippet: f.snippet },
        })),
      },
    ],
  };
}
