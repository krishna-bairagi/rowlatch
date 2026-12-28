import {
  analyzeSelectGrain, auditMigrationSequence, auditSchemaDiff, auditSqlSourceCode, auditTenantIsolation, encodeParse, encodeBind, encodeExecute, encodeSync, encodeErrorResponse,
  encodeMysqlComQuery, encodeMysqlErrPacket, parseDdlGrainCatalog, toHexDump,
  decodeFrontendFrame, decodeBackendFrame, SAAS_DEMO_CATALOG,
} from "@rowlatch/core";
import { button, codeBlock, dataTable, el, findings, heading, icon, metric, svg, tone, verdictBadge } from "../../shared/src/ui.ts";
import type { Preview } from "./engine.ts";

function gauge(score: number, color: string) {
  const ring = svg("svg", { viewBox: "0 0 130 72", "aria-hidden": "true" });
  for (let i = 0; i < 40; i++) {
    ring.append(svg("path", {
      d: "M6 65h10", transform: `rotate(${i * 180 / 39} 65 65)`,
      stroke: i < Math.round(score * .4) ? "currentColor" : "#303949", "stroke-width": "3.1",
    }));
  }
  const meter = el("div", "gauge " + color, ring, el("strong", "", String(score), el("small", "", "/100")),
    el("span", "", "Risk score"));
  meter.setAttribute("role", "meter");
  meter.setAttribute("aria-label", "Risk score");
  meter.setAttribute("aria-valuenow", String(score));
  meter.setAttribute("aria-valuemax", "100");
  return meter;
}

// The fixed five-table catalog uses four FK levels. All labels, actions and
// counts come from the catalog and the actual snapshot, including SET NULL.
function diagram(preview: Preview) {
  const blast = preview.snapshot?.blast;
  const map = el("div", "map");
  const lines = svg("svg", { viewBox: "0 0 1000 200", preserveAspectRatio: "none", "aria-hidden": "true" });
  map.append(lines);
  const paths: Record<string, string> = {
    users: "M210 100H265", orders: "M470 100C514 100 486 50 530 50",
    invoices: "M735 50H790", audit_logs: "M470 100C514 100 486 150 530 150",
  };
  for (const table of SAAS_DEMO_CATALOG.tables) {
    const impact = blast?.tableBreakdown.find((item) => item.table === table.name);
    const root = table.name === blast?.targetTable;
    const fk = SAAS_DEMO_CATALOG.foreignKeys.find((ref) => ref.fromTable === table.name);
    const setNull = impact?.role === "cascade_set_null";
    const color = root ? "info" : !impact ? "muted" : setNull ? "violet" : "warn";
    const count = impact?.rowCount ?? 0;
    if (fk) {
      lines.append(svg("path", {
        d: paths[table.name]!, class: root ? "muted" : color, "vector-effect": "non-scaling-stroke",
      }));
    }
    const label = root ? "root" : !impact ? "unaffected" : setNull ? "set null" : "cascade";
    const node = el("div", "entity " + color,
      el("div", "node-name", icon("table"), table.name),
      el("div", "node-data", el("strong", "", blast ? String(count) : "—"), blast ? label : "no preview"));
    if (fk) node.append(el("span", "direction " + (root ? "muted" : color)));
    node.title = fk ? `${fk.toTable}.${fk.toColumn} → ${fk.fromTable}.${fk.fromColumn} · ON DELETE ${fk.onDelete}` : "Parent table";
    map.append(node);
  }
  return el("div", "map-area", map);
}

export function verdictPanel(preview: Preview, navigate: (key: "rows" | "locks") => void) {
  const { result, snapshot, hook } = preview;
  const blast = snapshot?.blast;
  const summary = result.verdict === "HOLD_APPROVAL" ? "Human approval required"
    : result.verdict === "BLOCK" ? "Blocked by policy" : "Passed policy checks";
  const left = el("section", "card",
    el("div", "decision split",
      el("div", "stack-sm", el("h2", "eyebrow", "Airlock verdict"), verdictBadge(result.verdict),
        el("p", "", hook ? `${hook.tool} · Exit code ${hook.exitCode}` : summary)),
      gauge(result.riskScore, tone(result.verdict))),
    findings(result.findings));
  const link = blast ? button("View row diff", () => navigate("rows"), "link")
    : button("Inspect DDL locks", () => navigate("locks"), "link");
  link.append(icon("arrow"));
  const right = el("section", "card blast", heading("Blast radius", "radius", blast || preview.hazards.length ? link : null),
    el("div", "metrics",
      metric("Root rows", blast?.rootRowCount ?? "—", "info"),
      metric("Cascaded rows", blast?.cascadeRowCount ?? "—", "warn"),
      metric("Total affected", blast?.totalAffectedRows ?? "—")),
    el("div", "map-title", icon("branch"), "Foreign key cascade"),
    diagram(preview));
  if (!blast) right.append(el("p", "map-hint", "Schema only · No row-level snapshot for this input."));
  return el("div", "cols overview", left, right);
}

export function wirePanel({ sql, result, displayDialect, mysqlDdl }: Preview) {
  if (displayDialect === "mysql") {
    const panel = el("section", "card", heading("MySQL 8.4 wire & InnoDB DDL", "activity", el("span", "mono muted", "COM_QUERY 0x03")));
    if (!sql) {
      panel.append(el("p", "empty", "Enter SQL to encode MySQL 8.4 binary frames and analyze InnoDB Online DDL."));
      return panel;
    }
    if (mysqlDdl) {
      const cls = mysqlDdl.severity === "critical" ? "danger" : mysqlDdl.severity === "warn" ? "warn" : "safe";
      panel.append(el("div", "pad stack",
        el("div", "metrics",
          metric("Algorithm", mysqlDdl.algorithm, cls),
          metric("Lock level", mysqlDdl.lockLevel, cls),
          metric("Table rebuild", mysqlDdl.rebuildsTable ? "Yes" : "No", mysqlDdl.rebuildsTable ? "danger" : "safe")),
        el("p", "", mysqlDdl.reason),
        el("p", "note " + cls, mysqlDdl.remediation)));
    }
    const queryFrame = encodeMysqlComQuery(sql, 0);
    panel.append(el("div", "packet",
      el("div", "split", el("strong", "info", "COM_QUERY (0x03)"), el("span", "muted", `Frontend · ${queryFrame.length} B`)),
      el("pre", "mono", toHexDump(queryFrame, queryFrame.length))));
    if (result.verdict !== "ALLOW" || mysqlDdl?.severity === "critical") {
      const errFrame = encodeMysqlErrPacket(
        "RowLatch MySQL Airlock " + (mysqlDdl?.severity === "critical" ? "BLOCK (InnoDB COPY)" : result.verdict),
        { errorCode: 1142, sqlState: "42000", sequenceId: 1 }
      );
      panel.append(el("div", "packet",
        el("div", "split", el("strong", "danger", "ERR_Packet (0xFF)"), el("span", "muted", `Backend · ${errFrame.length} B`)),
        el("pre", "mono", toHexDump(errFrame, errFrame.length))));
    }
    return panel;
  }
  const panel = el("section", "card", heading("PGv3 wire inspector", "activity", el("span", "mono muted", "Extended query")));
  if (!sql) {
    panel.append(el("p", "empty", "Enter SQL or a command with embedded SQL to encode frames."));
    return panel;
  }
  const frames = [encodeParse("rl", sql), encodeBind("", "rl"), encodeExecute(), encodeSync()];
  const packet = (kind: string, bytes: Uint8Array, backend = false) => {
    panel.append(el("div", "packet",
      el("div", "split", el("strong", backend ? "danger" : "info", kind),
        el("span", "muted", `${backend ? "Backend" : "Frontend"} · ${bytes.length} B`)),
      el("pre", "mono", toHexDump(bytes, bytes.length))));
  };
  for (const bytes of frames) packet(decodeFrontendFrame(bytes)!.message.kind, bytes);
  if (result.verdict !== "ALLOW") {
    const response = encodeErrorResponse({
      code: result.verdict === "BLOCK" ? "42501" : "RL001", message: "RowLatch Airlock " + result.verdict,
      detail: result.findings[0]?.message, hint: result.findings[0]?.remediation,
    });
    packet(decodeBackendFrame(response)!.message.kind, response, true);
  }
  return panel;
}

export interface GrainPreset {
  id: string;
  label: string;
  ddl: string;
  sql: string;
}

export const DEFAULT_GRAIN_DDL = `CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL
);
CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  amount_cents INTEGER NOT NULL
);
CREATE TABLE line_items (
  id INTEGER PRIMARY KEY,
  order_id INTEGER NOT NULL,
  sku TEXT NOT NULL,
  qty INTEGER NOT NULL
);
CREATE TABLE projects (
  id INTEGER PRIMARY KEY,
  owner_id INTEGER
);`;

export const GRAIN_PRESETS: GrainPreset[] = [
  {
    id: "fanout",
    label: "1:N Revenue Double-Count",
    ddl: DEFAULT_GRAIN_DDL,
    sql: "SELECT o.user_id, SUM(o.amount_cents) AS total_rev\nFROM orders o\nJOIN line_items li ON li.order_id = o.id\nGROUP BY o.user_id;",
  },
  {
    id: "kleene",
    label: "Kleene LEFT JOIN Collapse",
    ddl: DEFAULT_GRAIN_DDL,
    sql: "SELECT u.id, o.amount_cents\nFROM users u\nLEFT JOIN orders o ON o.user_id = u.id\nWHERE o.amount_cents > 0;",
  },
  {
    id: "notin",
    label: "Nullable NOT IN Wipeout",
    ddl: DEFAULT_GRAIN_DDL,
    sql: "SELECT u.id, u.email\nFROM users u\nWHERE u.id NOT IN (SELECT owner_id FROM projects);",
  },
  {
    id: "unbound",
    label: "Unbound Table (Tri-State)",
    ddl: "CREATE TABLE raw_events (org_id INTEGER, amount INTEGER);\nCREATE TABLE raw_clicks (org_id INTEGER, url TEXT);",
    sql: "SELECT e.org_id, SUM(e.amount)\nFROM raw_events e\nJOIN raw_clicks c ON c.org_id = e.org_id\nGROUP BY e.org_id;",
  },
];

export function grainPanel(
  state: { ddl: string; sql: string },
  onUpdate: (next: { ddl: string; sql: string }) => void,
) {
  const catalog = parseDdlGrainCatalog(state.ddl);
  const report = analyzeSelectGrain(state.sql, catalog);
  const verdictTone = report.verdict === "PROVEN_GRAIN_SAFE" ? "safe"
    : report.verdict === "PROVEN_BUG_WITH_WITNESS" ? "danger" : "warn";
  const badge = el("span", "badge " + verdictTone,
    icon(report.verdict === "PROVEN_GRAIN_SAFE" ? "shield" : report.verdict === "PROVEN_BUG_WITH_WITNESS" ? "block" : "alert"),
    report.verdict);

  const presetBar = el("div", "actions pad");
  for (const preset of GRAIN_PRESETS) {
    const p = button(preset.label, () => onUpdate({ ddl: preset.ddl, sql: preset.sql }), "pill", "layers");
    p.setAttribute("aria-pressed", String(state.sql.trim() === preset.sql.trim() && state.ddl.trim() === preset.ddl.trim()));
    presetBar.append(p);
  }

  const sqlBox = el("textarea", "code");
  sqlBox.value = state.sql;
  sqlBox.rows = 5;
  sqlBox.style.width = "100%";
  sqlBox.style.resize = "vertical";
  sqlBox.setAttribute("aria-label", "SELECT query to prove");
  sqlBox.addEventListener("change", () => onUpdate({ ddl: state.ddl, sql: sqlBox.value }));

  const ddlBox = el("textarea", "code");
  ddlBox.value = state.ddl;
  ddlBox.rows = 7;
  ddlBox.style.width = "100%";
  ddlBox.style.resize = "vertical";
  ddlBox.setAttribute("aria-label", "CREATE TABLE DDL constraints");
  ddlBox.addEventListener("change", () => onUpdate({ ddl: ddlBox.value, sql: state.sql }));

  const proveBtn = button("Prove Grain & Synthesize Witness", () => onUpdate({ ddl: ddlBox.value, sql: sqlBox.value }), "primary", "play");

  const joinRows = report.joins.map((j) => [
    j.joinType,
    `${j.leftTable} (${j.leftAlias}) ⋈ ${j.rightTable} (${j.rightAlias})`,
    el("span", "badge " + (j.cardinality === "1:N" || j.cardinality === "M:N" ? "danger" : j.cardinality === "UNBOUND" ? "warn" : "safe"), j.cardinality),
    j.eqPairs.map((p) => `${p.leftCol} = ${p.rightCol}`).join(", ") || "—",
    j.multipliesLeftGrain ? "YES (multiplies left)" : j.multipliesRightGrain ? "Right side" : "Preserved",
  ]);

  const findingsWrap = el("div", "stack");
  if (!report.findings.length) {
    findingsWrap.append(el("p", "note safe", "PROVEN_GRAIN_SAFE: All joined relations have declared PK/UNIQUE keys and zero fanout, Kleene outer-join collapse, or nullable NOT IN bugs."));
  }
  for (const f of report.findings) {
    const card = el("section", "card",
      heading(f.code.replaceAll("_", " "), f.severity === "error" ? "block" : "alert",
        el("span", "badge " + (f.severity === "error" ? "danger" : "warn"), f.severity.toUpperCase())),
      el("div", "pad stack", el("p", "", f.message)));
    if (f.witness) {
      const w = f.witness;
      const metrics = el("div", "metrics",
        metric("Expected (True)", w.expectedSummary, "safe"),
        metric("Buggy Query Output", w.actualBuggySummary, "danger"),
        ...(w.inflationPct != null ? [metric("Error Inflation", `+${w.inflationPct}%`, "danger")] : []));
      card.append(el("div", "pad stack", el("h3", "", "Minimal Counterexample Witness"), metrics));
      for (const [tblName, rows] of Object.entries(w.tables)) {
        if (!rows.length) continue;
        const cols = Object.keys(rows[0]!);
        card.append(el("div", "pad stack-sm",
          el("strong", "mono", `Table: ${tblName} (${rows.length} rows)`),
          dataTable(cols, rows.map((r) => cols.map((c) => r[c] === null ? el("span", "muted", "NULL") : String(r[c]))))));
      }
    }
    if (f.suggestedCteFix) {
      const fixSql = f.suggestedCteFix;
      card.append(
        codeBlock("Pre-Aggregated Safe Rewrite", fixSql),
        el("div", "pad", button("Load Safe Rewrite & Re-Prove", () => onUpdate({ ddl: state.ddl, sql: fixSql }), "primary", "shield")));
    }
    findingsWrap.append(card);
  }

  return el("div", "stack",
    el("section", "card",
      heading("SQL SELECT Grain & 3-Row Witness Prover (v0.4.0)", "layers", badge),
      presetBar,
      el("div", "cols pad",
        el("div", "stack-sm", el("label", "eyebrow", "SELECT Query"), sqlBox, el("div", "actions", proveBtn)),
        el("div", "stack-sm", el("label", "eyebrow", "DDL Schema (PRIMARY KEY / UNIQUE / NOT NULL)"), ddlBox)),
      report.joins.length ? dataTable(["Join", "Edge", "Cardinality", "Equi-Join Keys", "Grain Multiplication"], joinRows) : null),
    findingsWrap);
}

export const MIGRATION_PRESETS: Array<{ id: string; label: string; filename: string; sql: string }> = [
  {
    id: "hazard",
    label: "Hazardous Deploy (4 Findings)",
    filename: "20261228_break_users.sql",
    sql: "ALTER TABLE users DROP COLUMN legacy_tier;\nALTER TABLE users ADD COLUMN plan_id INTEGER NOT NULL;\nCREATE INDEX idx_users_plan ON users(plan_id);",
  },
  {
    id: "clean",
    label: "Clean Expand-Contract",
    filename: "20261228_safe_expand_contract.sql",
    sql: "-- rowlatch-expand-contract: deprecated-in-v4.2\nSET lock_timeout = '3s';\nALTER TABLE users ADD COLUMN plan_id INTEGER DEFAULT 0 NOT NULL;\nALTER TABLE users ADD CONSTRAINT fk_plan FOREIGN KEY (plan_id) REFERENCES plans(id) NOT VALID;\nCREATE INDEX CONCURRENTLY idx_users_plan ON users(plan_id);",
  },
];

export function migrationPanel(
  state: { filename: string; sql: string },
  onUpdate: (next: { filename: string; sql: string }) => void,
) {
  const report = auditMigrationSequence([{ filename: state.filename, sql: state.sql }]);
  const badge = el(
    "span",
    "badge " + (report.passed ? "safe" : "danger"),
    icon(report.passed ? "shield" : "block"),
    report.passed ? "MIGRATION_SEQUENCE_PASSED" : `BLOCKED (${report.blockCount} blocks, ${report.warnCount} warns)`,
  );

  const presets = el("div", "actions pad");
  for (const preset of MIGRATION_PRESETS) {
    const p = button(preset.label, () => onUpdate({ filename: preset.filename, sql: preset.sql }), "pill", "lock");
    p.setAttribute("aria-pressed", String(state.sql.trim() === preset.sql.trim()));
    presets.append(p);
  }

  const box = el("textarea", "code");
  box.value = state.sql;
  box.rows = 5;
  box.style.width = "100%";
  box.style.resize = "vertical";
  box.setAttribute("aria-label", "Migration SQL file to audit");
  box.addEventListener("change", () => onUpdate({ filename: state.filename, sql: box.value }));

  const auditBtn = button("Audit Expand-Contract Sequence", () => onUpdate({ filename: state.filename, sql: box.value }), "primary", "play");

  const rows = report.findings.map((f) => [
    el("span", "badge " + (f.severity === "block" ? "danger" : "warn"), f.code),
    f.severity.toUpperCase(),
    el("code", "mono", f.statementSnippet),
    f.remediation,
  ]);

  return el("section", "card",
    heading("Zero-Downtime Expand-Contract Migration Verifier (v0.6.0)", "lock", badge),
    presets,
    el("div", "pad stack-sm", box, el("div", "actions", auditBtn)),
    rows.length
      ? dataTable(["Rule", "Severity", "Statement", "Zero-Downtime Remediation"], rows)
      : el("p", "note safe", "MIGRATION_SEQUENCE_PASSED: Zero lock-timeout, breaking drop/rename, NOT NULL, unvalidated constraint, or non-concurrent index hazards."));
}

export const RLS_PRESETS: Array<{ id: string; label: string; sql: string }> = [
  {
    id: "unsafe",
    label: "Unsafe RLS Bypass (3 Findings)",
    sql: "ALTER TABLE invoices DISABLE ROW LEVEL SECURITY;\nCREATE POLICY open_all ON invoices FOR SELECT USING (true);\nSELECT id, amount_cents FROM orders WHERE status = 'open';",
  },
  {
    id: "clean",
    label: "Clean Tenant Isolation",
    sql: "ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\nCREATE POLICY tenant_iso ON invoices FOR ALL USING (tenant_id = current_setting('app.tenant_id')::uuid);\nSELECT id, amount_cents FROM orders WHERE tenant_id = $1 AND status = 'open';",
  },
];

export function rlsPanel(
  sql: string,
  onUpdate: (nextSql: string) => void,
) {
  const report = auditTenantIsolation(sql);
  const badge = el(
    "span",
    "badge " + (report.passed ? "safe" : "danger"),
    icon(report.passed ? "shield" : "block"),
    report.passed ? "RLS_ISOLATION_PASSED" : `RLS_BLOCKED (${report.blockCount} blocks)`,
  );
  const presets = el("div", "actions pad");
  for (const preset of RLS_PRESETS) {
    const p = button(preset.label, () => onUpdate(preset.sql), "pill", "shield");
    p.setAttribute("aria-pressed", String(sql.trim() === preset.sql.trim()));
    presets.append(p);
  }
  const rows = report.findings.map((f) => [
    el("span", "badge danger", f.code),
    el("code", "mono", f.statementSnippet),
    f.remediation,
  ]);
  return el("section", "card",
    heading("RLS & Multi-Tenant Predicate Isolation Prover (v0.7.0)", "shield", badge),
    presets,
    rows.length
      ? dataTable(["Rule", "Statement", "Tenant Isolation Remediation"], rows)
      : el("p", "note safe", "RLS_ISOLATION_PASSED: All tenant tables enforce ROW LEVEL SECURITY, pinned search_path, and explicit tenant predicates."));
}

export const SQL_CODE_PRESETS: Array<{ id: string; label: string; filename: string; code: string }> = [
  {
    id: "sqli",
    label: "Unsafe SQLi Vectors (3 Findings)",
    filename: "src/api/users.ts",
    code: [
      'const query = "SELECT * FROM users WHERE email = \'" + userInput + "\'";',
      "await db.query(query);",
      "await prisma.$queryRaw(Prisma.sql`SELECT * FROM ${Prisma.raw(tableName)}`);",
      "await db.query(`DELETE FROM sessions WHERE id = ${req.params.id}`);",
    ].join("\n"),
  },
  {
    id: "clean",
    label: "Clean Parameterized SQL",
    filename: "src/api/users.ts",
    code: [
      'await db.query("SELECT id, email FROM users WHERE email = $1", [userInput]);',
      "await prisma.$queryRaw(Prisma.sql`SELECT id FROM users WHERE org_id = ${orgId}`);",
    ].join("\n"),
  },
];

export function sqlCodePanel(
  state: { filename: string; code: string },
  onUpdate: (next: { filename: string; code: string }) => void,
) {
  const report = auditSqlSourceCode([{ filename: state.filename, content: state.code }]);
  const badge = el(
    "span",
    "badge " + (report.passed ? "safe" : "danger"),
    icon(report.passed ? "shield" : "block"),
    report.passed ? "SQL_CODE_AUDIT_PASSED" : `SQLI_BLOCKED (${report.blockCount} blocks)`,
  );
  const presets = el("div", "actions pad");
  for (const preset of SQL_CODE_PRESETS) {
    const p = button(preset.label, () => onUpdate({ filename: preset.filename, code: preset.code }), "pill", "shield");
    p.setAttribute("aria-pressed", String(state.code.trim() === preset.code.trim()));
    presets.append(p);
  }
  const rows = report.findings.map((f) => [
    el("span", "badge danger", f.code),
    `L${f.lineNumber}`,
    el("code", "mono", f.snippet),
    f.remediation,
  ]);
  return el("section", "card",
    heading("Static SQL-Injection & Raw-Query Source Auditor (v1.4.0)", "shield", badge),
    presets,
    rows.length
      ? dataTable(["Rule", "Line", "Source Sink", "Remediation"], rows)
      : el("p", "note safe", "SQL_CODE_AUDIT_PASSED: All database queries use parameterized placeholders ($1 / Prisma.sql) with zero string interpolation or Prisma.raw sinks."));
}

export const SCHEMA_DIFF_PRESETS: Array<{ id: string; label: string; before: string; after: string }> = [
  {
    id: "destructive",
    label: "Destructive Schema Drift (3 Findings)",
    before: "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT NOT NULL, bio VARCHAR(255), legacy_tag TEXT);",
    after: "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT NOT NULL, bio VARCHAR(10), CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);",
  },
  {
    id: "clean",
    label: "Clean Expand-Only Prisma Schema",
    before: "model User { id Int @id }",
    after: "model User { id Int @id\n locale String?\n posts Post[] }",
  },
];

export function schemaDiffPanel(
  state: { before: string; after: string },
  onUpdate: (next: { before: string; after: string }) => void,
) {
  const report = auditSchemaDiff(state.before, state.after);
  const badge = el(
    "span",
    "badge " + (report.passed ? "safe" : "danger"),
    icon(report.passed ? "shield" : "block"),
    report.passed ? "SCHEMA_DIFF_PASSED" : `SCHEMA_DRIFT_BLOCKED (${report.blockCount} blocks)`,
  );
  const presets = el("div", "actions pad");
  for (const preset of SCHEMA_DIFF_PRESETS) {
    const p = button(preset.label, () => onUpdate({ before: preset.before, after: preset.after }), "pill", "layers");
    p.setAttribute("aria-pressed", String(state.after.trim() === preset.after.trim()));
    presets.append(p);
  }
  const rows = report.findings.map((f) => [
    el("span", "badge danger", f.code),
    el("code", "mono", f.field ? `${f.model}.${f.field}` : f.model),
    f.reason,
  ]);
  return el("section", "card",
    heading("O(n) Prisma & SQL Schema-Drift Auditor (v2.0.0)", "layers", badge),
    presets,
    rows.length
      ? dataTable(["Rule", "Target", "Destructive Drift Detected"], rows)
      : el("p", "note safe", "SCHEMA_DIFF_PASSED: Zero dropped models/columns, zero VARCHAR/DECIMAL narrowing, zero un-defaulted NOT NULL, and zero new ON DELETE CASCADE."));
}
