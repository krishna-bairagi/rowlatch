import {
  PLAYGROUND_SCENARIOS,
  type ChangeReceiptPayload,
} from "@rowlatch/core";
import {
  brand, button, codeBlock, dataTable, diffsTable, editor, el, fields, get, heading,
  icon, locks, rewriteStatement, tabs, type Icon,
} from "../../shared/src/ui.ts";
import { evaluate, freshDatabase, ReceiptChain, tamperByte, validateChanges, type Input, type PlaygroundDialect, type Preview } from "./engine.ts";
import { GRAIN_PRESETS, MIGRATION_PRESETS, RLS_PRESETS, SCHEMA_DIFF_PRESETS, SQL_CODE_PRESETS, grainPanel, migrationPanel, rlsPanel, schemaDiffPanel, sqlCodePanel, verdictPanel, wirePanel } from "./panels.ts";

type Tab = "verdict" | "rows" | "locks" | "grain" | "receipt" | "database";
type Phase = "preview" | "committed" | "aborted" | "undone";
type Lab = Awaited<ReturnType<ReceiptChain["issue"]>>;
let grainState = { ddl: GRAIN_PRESETS[0]!.ddl, sql: GRAIN_PRESETS[0]!.sql };
let migrationState = { filename: MIGRATION_PRESETS[0]!.filename, sql: MIGRATION_PRESETS[0]!.sql };
let rlsSql = RLS_PRESETS[0]!.sql;
let sqlCodeState = { filename: SQL_CODE_PRESETS[0]!.filename, code: SQL_CODE_PRESETS[0]!.code };
let schemaDiffState = { before: SCHEMA_DIFF_PRESETS[0]!.before, after: SCHEMA_DIFF_PRESETS[0]!.after };
const scenarios: Record<string, [string, Icon]> = {
  "wildcard-cascade-wipe": ["Cascade wipe", "branch"],
  "cte-sneaky-delete": ["Hidden CTE", "layers"],
  "ddl-volatile-rewrite": ["DDL lock outage", "lock"],
  "tautology-mass-delete": ["Tautology wipe", "alert"],
  "prisma-data-loss-hook": ["Prisma data loss", "terminal"],
  "bounded-update-cas-undo": ["CAS undo", "undo"],
};
const sql = get<HTMLTextAreaElement>("sql");
const mode = get<HTMLSelectElement>("mode");
const dialect = get<HTMLSelectElement>("dialect");
const tx = get<HTMLInputElement>("tx");
const analyze = get<HTMLButtonElement>("analyze");
const panel = get("panel");
const writeEditor = editor(sql);
const chain = new ReceiptChain();
const commits: { preview: Preview; receipt?: Lab; receiptError: string }[] = [];
let db = freshDatabase();
let selectedTable = "users";
let active: Tab = "verdict";
let preview: Preview | undefined;
let phase: Phase = "preview";
let receipt: Lab | undefined;
let receiptError = "";
let revision = 0;
let signing = 0;
let timer: number | undefined;
let busy = false;
let drifted = false;
let error = "";

const select = tabs<Tab>([
  ["verdict", "Airlock verdict", "shield"], ["rows", "Row diff & undo", "diff"],
  ["locks", "DDL & wire", "activity"], ["grain", "Grain witness", "layers"],
  ["receipt", "Receipt lab", "receipt"], ["database", "Live database", "database"],
], (key) => { active = key; render(); });
const count = el("span", "count");
get("tab-rows").append(count);
get("header").prepend(brand("Playground"));
const dbButton = button(db.catalog.databaseName, () => select("database"), "subtle mono", "database");
const resetButton = button("Reset DB", reset, "", "reset");
resetButton.title = "Reset live SaaS database";
get("runtime").append(dbButton, resetButton);
get("kind").prepend(icon("terminal"));
analyze.prepend(icon("play"));
analyze.append(el("kbd", "", /Mac/.test(navigator.platform) ? "⌘ ↵" : "Ctrl ↵"));
const pills = PLAYGROUND_SCENARIOS.map((scenario) => {
  const [name, glyph] = scenarios[scenario.id]!;
  const pill = button(name, () => {
    if (busy) return;
    mode.value = scenario.kind === "orm_hook" ? "orm_hook" : "sql";
    writeEditor(scenario.input);
    select("verdict");
    schedule();
  }, "pill", glyph);
  pill.title = scenario.title;
  get("scenarios").append(pill);
  return pill;
});

function message(value = "", color = "safe") {
  get("message").className = "note " + color;
  get("message").textContent = value;
}

function syncEditor(): Input {
  const match = PLAYGROUND_SCENARIOS.find((s) => s.input === sql.value.trim() && s.kind === mode.value);
  pills.forEach((pill, i) => pill.setAttribute("aria-pressed", String(match === PLAYGROUND_SCENARIOS[i])));
  const prompt = match?.promptContext.replace(/^User asked agent: '(.+)'$/, "“$1”")
    ?? (mode.value === "sql" ? "Edits run a read-only preview." : "Only the command text is analyzed.");
  get("prompt").replaceChildren(icon(match ? "bot" : "user"), el("code", "", match?.actor ?? "you"), el("span", "", prompt));
  get("seconds").textContent = tx.value + "s";
  return {
    text: sql.value.trim(), mode: mode.value as Input["mode"], actor: match?.actor ?? "playground-user",
    dialect: dialect.value as PlaygroundDialect, seconds: tx.valueAsNumber,
  };
}

function schedule(delay = 0, keepPanel = false) {
  if (busy) return;
  clearTimeout(timer);
  const id = ++revision;
  const input = syncEditor();
  preview = undefined;
  phase = "preview";
  drifted = false;
  error = "";
  message();
  if (!keepPanel) render();
  timer = window.setTimeout(async () => {
    try {
      if (!crypto.subtle) throw new Error("Open the playground on HTTPS or localhost to use Web Crypto.");
      if (!input.text) throw new Error("Enter SQL or an ORM command to start a preview.");
      const result = await evaluate(db, input);
      if (id !== revision) return;
      preview = result;
      sign(result, result.result.verdict === "BLOCK" ? "BLOCKED" : "HELD");
    } catch (cause) {
      if (id === revision) error = String(cause);
    }
    if (id === revision) render();
  }, delay);
}

async function sign(current: Preview, status: ChangeReceiptPayload["status"]) {
  const id = ++signing;
  const fresh = () => id === signing && current === preview;
  receipt = undefined;
  receiptError = "";
  try {
    const result = await chain.issue(current, status, fresh);
    if (fresh()) receipt = result;
  } catch (cause) {
    if (fresh()) receiptError = "Web Crypto Ed25519 unavailable. " + String(cause);
  }
  if (fresh() && active === "receipt") render();
}

function render() {
  count.hidden = !preview?.snapshot;
  count.textContent = String(preview?.snapshot?.blast.totalAffectedRows ?? 0);
  if (active === "database") panel.replaceChildren(databasePanel());
  else if (active === "grain") panel.replaceChildren(grainPanel(grainState, (next) => { grainState = next; render(); }));
  else if (!preview) panel.replaceChildren(el("p", "card empty " + (error ? "warn" : ""), error || "Analyzing input…"));
  else if (active === "verdict") panel.replaceChildren(verdictPanel(preview, select));
  else if (active === "rows") panel.replaceChildren(rowsPanel(preview));
  else if (active === "receipt") panel.replaceChildren(receiptPanel());
  else panel.replaceChildren(el("div", "stack",
    el("div", "cols",
      el("div", "stack", locks(preview.hazards, applyRewrite),
        preview.displayDialect === "sqlite" ? el("p", "note info", "PostgreSQL reference only. SQLite uses a different locking model.")
          : preview.displayDialect === "mysql" ? el("p", "note info", "MySQL 8.4 InnoDB Online DDL analysis is active on the right panel.") : null),
      wirePanel(preview)),
    migrationPanel(migrationState, (next) => { migrationState = next; render(); }),
    rlsPanel(rlsSql, (next) => { rlsSql = next; render(); }),
    sqlCodePanel(sqlCodeState, (next) => { sqlCodeState = next; render(); }),
    schemaDiffPanel(schemaDiffState, (next) => { schemaDiffState = next; render(); })));
}

function applyRewrite(rewrite: string, index: number) {
  if (!preview || busy) return;
  mode.value = "sql";
  dialect.value = "postgres";
  writeEditor(rewriteStatement(preview.sql, index, rewrite));
  schedule();
  message("Rewrite loaded in the editor. Review the new verdict before using this migration.", "info");
}

function reset() {
  if (busy) return;
  db = freshDatabase();
  commits.length = 0;
  schedule();
  message("SaaS database reset to the original rows.");
}

function signup() {
  if (busy) return;
  const org = db.getRows("organizations")[0];
  if (!org) return message("A signup needs an organization. Reset the database or undo the deletion.", "warn");
  const ids = new Set(db.getRows("users").map((row) => row.id));
  // Do not reuse a deleted customer's primary key during a surgical undo.
  for (const item of commits) for (const row of item.preview.snapshot!.blast.rowDiffs) {
    if (row.table === "users") ids.add(row.pk.id);
  }
  let id = 107;
  while (ids.has(id)) id++;
  db.insertConcurrentRow("users", { id, org_id: org.id, email: `signup-${id}@acme.io`, role: "member", status: "active" });
  selectedTable = "users";
  message(`Customer signup added users.id=${id}. The database now has ${db.getRows("users").length} users.`);
  render();
}

function drift(orderId: unknown) {
  if (busy || drifted || phase !== "preview") return;
  const order = db.getRows("orders").find((row) => row.id === orderId);
  if (!order || !db.mutateConcurrentRow("orders", "id", orderId, { amount_cents: Number(order.amount_cents) + 1 })) {
    return message("Order no longer exists. Analyze again to refresh the preview.", "warn");
  }
  drifted = true;
  selectedTable = "orders";
  message(`Order ${orderId} changed by one cent after preview. Approve this plan to trigger a ToCToU abort.`, "warn");
  render();
}

async function change(current: Preview, action: "commit" | "undo") {
  if (busy || current !== preview || !current.snapshot) return;
  if (action === "commit" && (phase !== "preview" || current.unavailable)) return;
  if (action === "undo" && (phase !== "committed" || commits.at(-1)?.preview !== current)) return;
  busy = true;
  const controls = [sql, tx, mode, dialect, analyze, resetButton, ...pills];
  controls.forEach((node) => node.disabled = true);
  render();
  const { blast, undoPlan } = current.snapshot;
  try {
    if (action === "commit") {
      const invalid = validateChanges(db, current.snapshot);
      if (invalid) throw new Error(invalid);
      const result = await db.commitWithCas(current.sql, blast.planHash);
      if (!result.committed) {
        phase = "aborted";
        message(result.abortedReason ?? "Commit aborted.", "danger");
        await sign(current, "TOCTOU_ABORTED");
      } else {
        phase = "committed";
        message(`Committed ${result.blast.totalAffectedRows} row changes. The live database has been updated.`);
        await sign(current, "APPROVED_COMMITTED");
        commits.push({ preview: current, receipt, receiptError });
      }
    } else {
      const result = await db.executeUndoWithCas(blast.rowDiffs, undoPlan.topologicalOrder);
      if (!result.undone) return message(result.abortedReason ?? "Undo aborted.", "danger");
      phase = "undone";
      commits.pop();
      message(`Surgical UNDO restored ${result.restoredRows} rows. Other live rows were left untouched.`);
      await sign(current, "UNDONE");
    }
  } catch (cause) {
    message(String(cause), "danger");
  } finally {
    controls.forEach((node) => node.disabled = false);
    busy = false;
    render();
  }
}

function reviewCommit() {
  const saved = commits.at(-1);
  if (busy || !saved) return;
  const previous = saved.preview;
  clearTimeout(timer);
  revision++;
  preview = previous;
  phase = "committed";
  writeEditor(previous.input.text);
  mode.value = previous.input.mode;
  dialect.value = previous.input.dialect;
  db.catalog.dialect = previous.dialect;
  tx.value = String(previous.input.seconds);
  syncEditor();
  message("Showing the last committed snapshot. Review its diff before undoing.", "info");
  receipt = saved.receipt;
  receiptError = saved.receiptError;
  render();
}

function rowsPanel(current: Preview) {
  const snapshot = current.snapshot;
  const order = snapshot?.blast.rowDiffs.find((row) => row.table === "orders" && row.op === "CASCADE_DELETE");
  const commit = button("Approve & Commit (CAS)", () => change(current, "commit"), "primary", "check");
  const inject = button("Inject Concurrent Customer Signup (+1 live row)", signup, "", "user");
  const mutate = button("Inject Concurrent Child Order Drift (Trigger ToCToU Abort!)", () => drift(order?.pk.id), "warn", "activity");
  const undo = button("Execute 1-Click Surgical UNDO", () => change(current, "undo"), "", "undo");
  const restore = button("Reset Live SaaS DB", reset, "subtle", "reset");
  commit.disabled = busy || phase !== "preview" || !!current.unavailable;
  inject.disabled = restore.disabled = busy;
  mutate.disabled = busy || !order || drifted || phase !== "preview" || commit.disabled;
  mutate.title = order ? "Trigger a ToCToU abort on the next commit" : "Preview a delete that cascades to orders to inject drift.";
  undo.disabled = busy || phase !== "committed";
  const status = el("span", "badge " + (phase === "aborted" ? "danger" : "info"), phase.toUpperCase());
  const hint = phase === "aborted" ? "Analyze again to capture the changed data."
    : phase === "committed" ? "Add a signup, then undo this commit. The new customer will remain."
    : phase === "undone" ? "Analyze again for a new preview." : current.unavailable ||
      (order ? "Inject drift before approval to test a ToCToU abort, or commit and try undo." : "Commit, add a signup, then undo. The new customer will remain.");
  const previous = commits.length && phase !== "committed" ? button("Review last commit", reviewCommit, "link", "undo") : null;
  return el("div", "stack",
    el("section", "card", heading("Row diff & CAS undo lab", "diff", status),
      el("div", "pad stack", el("p", "", hint), el("div", "actions", commit, undo, restore, previous),
        el("div", "actions inject", inject, mutate)),
      diffsTable(snapshot?.blast.rowDiffs ?? [])),
    snapshot ? codeBlock("CAS-guarded UNDO.sql", snapshot.undoPlan.undoSql) : null);
}

function databasePanel() {
  const tables = el("div", "actions pad");
  for (const table of db.catalog.tables) {
    const node = button(table.name, () => { selectedTable = table.name; render(); }, "pill mono", "table");
    node.append(el("span", "count", String(table.rowCountEstimate)));
    node.setAttribute("aria-pressed", String(table.name === selectedTable));
    tables.append(node);
  }
  const columns = db.catalog.tables.find((t) => t.name === selectedTable)!.columns.map((c) => c.name);
  const rows = db.getRows(selectedTable).sort((a, b) => Number(a.id) - Number(b.id));
  const table = dataTable(columns, rows.map((row) => columns.map((key) =>
    row[key] == null ? el("span", "muted", "NULL") : String(row[key]))));
  return el("section", "card", heading("Live SaaS database", "database",
    button("Inject concurrent signup (+1)", signup, "", "user")), tables, table,
    !rows.length ? el("p", "empty", "No rows in this table.") : null);
}

function receiptPanel() {
  const lab = receipt;
  if (!lab) return el("p", "card empty", receiptError || "Signing in this browser…");
  const { signed, sample, verification } = lab;
  const altered = sample.payload.sqlSha256 !== signed.payload.sqlSha256;
  const valid = verification.valid;
  async function verify(tamper = false) {
    if (!lab) return;
    const candidate = tamper ? (altered ? structuredClone(signed) : tamperByte(signed)) : sample;
    try {
      const result = await lab.check(candidate);
      if (lab !== receipt || lab.sample !== sample) return;
      lab.sample = candidate;
      lab.verification = result;
      if (active === "receipt") {
        render();
        if (!tamper) message(result.valid ? "Ed25519 signature verified." : "Receipt verification failed.", result.valid ? "safe" : "danger");
        else message();
      }
    } catch (cause) {
      if (lab === receipt) message(String(cause), "danger");
    }
  }
  const status = el("span", "badge " + (valid ? "safe" : "danger"),
    icon(valid ? "shield" : "block"), valid ? "VALID" : "INVALID");
  status.setAttribute("role", "status");
  return el("div", "cols",
    el("section", "card", heading("Ed25519 receipt", "receipt", status),
      el("div", "pad stack",
        el("p", "", "Signed with a browser-session key. Tampering changes one byte of a copy and keeps the chain intact."),
        el("div", "actions", button(altered ? "Restore original" : "Tamper 1 Byte", () => verify(true), "warn", "activity"),
          button("Re-Verify", () => verify(), "primary", "shield")),
        altered ? el("p", "mono warn", `sqlSha256[0] · ${signed.payload.sqlSha256[0]} → ${sample.payload.sqlSha256[0]}`) : null,
        ...verification.errors.map((error) => el("p", "note danger", error)),
        fields([["Status", sample.payload.status], ["Public key", sample.publicKeyHex],
          ["Fingerprint", sample.keyFingerprint], ["Previous SHA-256", sample.payload.prevReceiptHash],
          ["Payload SHA-256", sample.payloadSha256], ["Signature", sample.signatureHex]]))),
    codeBlock("Database change receipt", JSON.stringify(sample.payload, null, 2)));
}

sql.addEventListener("input", () => schedule(180));
tx.addEventListener("input", () => {
  get("seconds").textContent = tx.value + "s";
  // Changing a DDL parameter must not replace a frozen row preview after drift.
  if (!preview || preview.hazards.length) schedule(0, true);
});
for (const control of [mode, dialect]) control.addEventListener("change", () => schedule());
function run() {
  if (busy) return;
  schedule();
  if (active === "database") select("verdict");
}
analyze.addEventListener("click", run);
sql.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    run();
  }
});
pills[0]!.click();
