import type { EvaluationResult, ProposalRecord, VerifyReceiptResult } from "@rowlatch/core";
import {
  brand, button, editor, el, findings, get, heading, icon, locks, rewriteStatement, tabs, verdictBadge,
} from "../../shared/src/ui.ts";
import { StudioClient, Unauthorized, type StudioData } from "./client.ts";
import { ledgerView, queueView, schemaView, type Decision } from "./views.ts";

const storageKey = "rowlatch-studio-token";
const url = new URL(location.href);
let initial = url.searchParams.get("token");
if (initial !== null) {
  url.searchParams.delete("token");
  history.replaceState(history.state, "", url.pathname + url.search + url.hash);
} else {
  try { initial = sessionStorage.getItem(storageKey); } catch { /* Storage is optional. */ }
}

type Tab = "queue" | "propose" | "schema" | "migration" | "ledger";
const panel = get("panel");
const login = get("login");
const studio = get("studio");
const tokenField = get<HTMLInputElement>("token");
const connectButton = get<HTMLButtonElement>("connect");
const disconnectButton = button("Disconnect", () => disconnect(), "", "signout");
const reload = button("Refresh", () => refresh(true), "subtle", "reset");
const dbName = el("span", "inline mono");
let client: StudioClient | undefined;
let data: StudioData | undefined;
let active: Tab = "queue";
let selected = "";
let table = "";
let retryTimer: number | undefined;
let pollTimer: number | undefined;
let refreshTimer: number | undefined;
let generation = 0;
let saving = false;
let proposalEditor: HTMLElement | undefined;
let migrationEditor: HTMLElement | undefined;

get("address").textContent = location.host;
get("header").prepend(brand("Local Studio"));
get("runtime").prepend(dbName);
get("runtime").append(reload, disconnectButton);
get("emblem").append(icon("lock"));
connectButton.append(icon("arrow"));
const select = tabs<Tab>([
  ["queue", "Proposal queue", "shield"], ["propose", "New SQL proposal", "terminal"],
  ["schema", "Schema & FKs", "branch"], ["migration", "Migration locks", "lock"],
  ["ledger", "Receipt ledger", "receipt"],
], (key) => {
  active = key;
  message();
  render();
});
const pending = el("span", "count");
get("tab-queue").append(pending);

function connection(label: string, color: string) {
  get("connection").replaceChildren(el("span", "dot " + color), label);
}
function message(value = "", tone = "safe") {
  get("message").className = "note " + tone;
  get("message").textContent = value;
}
function showLogin(error = "") {
  studio.hidden = true;
  login.hidden = false;
  reload.hidden = disconnectButton.hidden = dbName.hidden = true;
  tokenField.value = "";
  get("auth-error").textContent = error;
  connection("Disconnected", "muted");
  tokenField.focus();
}
function disconnect(error = "") {
  clearTimeout(retryTimer);
  clearTimeout(refreshTimer);
  clearInterval(pollTimer);
  client?.close();
  client = data = proposalEditor = migrationEditor = undefined;
  panel.inert = false;
  saving = false;
  table = selected = "";
  try { sessionStorage.removeItem(storageKey); } catch { /* No storage access. */ }
  panel.replaceChildren();
  dbName.replaceChildren();
  pending.textContent = "";
  message();
  showLogin(error);
}
function failure(session: StudioClient, cause: unknown) {
  if (session !== client) return;
  if (cause instanceof Unauthorized) disconnect(cause.message);
  else message(cause instanceof Error ? cause.message : "Studio request failed.", "danger");
}

async function connect(token: string) {
  if (!token || connectButton.disabled) return;
  connectButton.disabled = tokenField.disabled = true;
  get("auth-error").textContent = "";
  tokenField.value = "";
  connection("Connecting", "warn");
  try {
    if (!/^[\x21-\x7e]+$/.test(token)) throw new Error("Invalid bearer token format.");
    const session = new StudioClient(token);
    client = session;
    data = await session.load();
    try { sessionStorage.setItem(storageKey, token); } catch { /* Keep the token only in memory. */ }
    login.hidden = true;
    studio.hidden = dbName.hidden = reload.hidden = disconnectButton.hidden = false;
    select("queue");
    void listen(session);
    // CLI and MCP can update the SQLite store outside the daemon's SSE process.
    pollTimer = window.setInterval(() => { if (!document.hidden) void refresh(); }, 15000);
  } catch (cause) {
    disconnect(cause instanceof Error ? cause.message : "Could not connect to Studio.");
  } finally {
    connectButton.disabled = tokenField.disabled = false;
  }
}

async function listen(session: StudioClient, delay = 1000) {
  function update() {
    if (session !== client) return;
    clearTimeout(refreshTimer);
    refreshTimer = window.setTimeout(() => refresh(), 100);
  }
  try {
    await session.listen(() => {
      if (session !== client) return;
      delay = 1000;
      connection("SSE live", "safe");
      update();
    }, update);
  } catch (cause) {
    if (cause instanceof Unauthorized) return failure(session, cause);
  }
  if (session !== client) return;
  connection("SSE reconnecting", "warn");
  retryTimer = window.setTimeout(() => listen(session, Math.min(delay * 2, 15000)), delay);
}

async function refresh(manual = false) {
  const session = client;
  if (!session || !data) return;
  const id = ++generation;
  try {
    const fresh = await session.load();
    if (session !== client || id !== generation) return;
    const changed = JSON.stringify(fresh) !== JSON.stringify(data);
    data = fresh;
    if (changed || manual) render();
    if (manual) message("Studio refreshed.");
  } catch (cause) {
    failure(session, cause);
  }
}

async function mutate(path: string, body: object, submitted = false) {
  const session = client;
  if (!session || saving) return;
  saving = true;
  message("Waiting for the daemon…", "info");
  panel.inert = true;
  try {
    const result = await session.json<{ proposal: ProposalRecord; restoredRows?: number }>(path, body);
    if (session !== client) return;
    const proposal = result.proposal;
    selected = proposal.id;
    if (submitted) proposalEditor = undefined;
    if (data) data.proposals = [proposal, ...data.proposals.filter((p) => p.id !== proposal.id)].slice(0, 100);
    select("queue");
    message(result.restoredRows !== undefined ? `Surgical undo restored ${result.restoredRows} rows.`
      : `${proposal.id} · ${proposal.status}`, proposal.status === "BLOCKED" ? "danger" : "safe");
  } catch (cause) {
    failure(session, cause);
  } finally {
    if (session === client) {
      saving = false;
      panel.inert = false;
      await refresh();
    }
  }
}

function decide(proposal: ProposalRecord, action: Decision) {
  const path = `proposals/${encodeURIComponent(proposal.id)}/${action}`;
  void mutate(path, { approver: "human-operator" });
}

function sqlTool(migration: boolean) {
  const sql = el("textarea");
  sql.wrap = "off";
  sql.spellcheck = false;
  sql.autocapitalize = "off";
  sql.placeholder = migration ? "ALTER TABLE …" : "Enter a SQL statement to preview…";
  sql.setAttribute("aria-label", migration ? "Migration SQL" : "Proposal SQL");
  const box = el("div", "editor", sql);
  const write = editor(sql);
  const actor = el("input");
  actor.value = "studio-user";
  actor.setAttribute("aria-label", "Proposal actor");
  const dialect = el("select");
  dialect.setAttribute("aria-label", "Migration dialect");
  for (const [key, label] of Object.entries({ postgres: "PostgreSQL", sqlite: "SQLite" })) {
    const option = el("option", "", label);
    option.value = key;
    dialect.append(option);
  }
  const result = el("div", "stack");
  const run = button(migration ? "Check migration" : "Preview & queue", submit, "primary", "play");
  const hint = migration ? "Analyze locks and rewrites without running the migration."
    : "Submit for review. Approval is a separate action that writes to the live database.";
  let revision = 0;
  function clear() {
    revision++;
    result.replaceChildren();
  }
  sql.addEventListener("input", clear);
  dialect.addEventListener("change", clear);
  sql.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      run.click();
    }
  });
  async function submit() {
    const session = client;
    const text = sql.value.trim();
    if (!session || !text) {
      sql.focus();
      return message("Enter SQL first.", "warn");
    }
    if (!migration) return mutate("propose", { sql: text, actor: actor.value.trim() || "studio-user" }, true);
    const id = ++revision;
    message();
    run.disabled = true;
    try {
      const { evaluation } = await session.json<{ evaluation: EvaluationResult }>("check-migration", {
        sql: text, dialect: dialect.value,
      });
      if (session !== client || id !== revision) return;
      const decision = el("section", "card", heading("Migration verdict", "shield", verdictBadge(evaluation.verdict)),
        el("div", "pad mono", `Risk score ${evaluation.riskScore}/100`), findings(evaluation.findings));
      const matrix = locks(evaluation.lockHazards, (rewrite, index) => {
        write(rewriteStatement(sql.value, index, rewrite));
        clear();
        sql.focus();
        message("Suggested SQL loaded for review. Check again to evaluate this rewrite.", "info");
      });
      result.replaceChildren(el("div", "cols", decision, matrix));
    } catch (cause) {
      failure(session, cause);
    } finally {
      run.disabled = false;
    }
  }
  return el("div", "stack",
    el("section", "card", heading(migration ? "Migration DDL lock checker" : "New SQL proposal", "terminal",
      migration ? dialect : el("label", "inline", "Actor", actor)), box, el("div", "pad split", el("p", "", hint), run)), result);
}

function render() {
  if (!data) return;
  const { schema, keyFingerprint, publicKeyHex, receipts, proposals } = data;
  if (!proposals.some((p) => p.id === selected)) {
    selected = proposals.find((p) => p.status === "PENDING")?.id ?? proposals[0]?.id ?? "";
  }
  dbName.replaceChildren(icon("database"), schema.databaseName);
  pending.textContent = String(proposals.filter((p) => p.status === "PENDING").length);
  if (active === "queue") panel.replaceChildren(queueView(proposals, schema.databaseName, selected,
    (id) => { selected = id; render(); }, decide, () => select("propose")));
  if (active === "schema") panel.replaceChildren(schemaView(schema, table, (name) => { table = name; render(); }));
  if (active === "ledger") panel.replaceChildren(ledgerView(receipts, keyFingerprint, publicKeyHex, async (receipt, previous) => {
    const session = client;
    if (!session) return;
    try {
      const { result } = await session.json<{ result: VerifyReceiptResult }>("receipts/verify", {
        receipt, pinnedFingerprint: keyFingerprint,
      });
      if (previous && previous !== receipt.payload.prevReceiptHash) {
        result.errors.push("The previous receipt hash differs from the ledger.");
        result.valid = false;
      }
      return result;
    } catch (cause) {
      failure(session, cause);
    }
  }));
  if (active === "propose" || active === "migration") {
    const view = active === "propose" ? proposalEditor ??= sqlTool(false) : migrationEditor ??= sqlTool(true);
    if (panel.firstChild !== view) panel.replaceChildren(view);
  }
}

get("auth").addEventListener("submit", (event) => {
  event.preventDefault();
  void connect(tokenField.value.trim().replace(/^Bearer\s+/i, ""));
});
document.addEventListener("visibilitychange", () => { if (!document.hidden) void refresh(); });
showLogin();
if (initial) void connect(initial);
initial = null;
