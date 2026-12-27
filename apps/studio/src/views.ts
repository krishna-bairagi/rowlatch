import {
  computeCascadeGraph, type ProposalRecord, type SchemaCatalog, type SignedChangeReceipt,
  type VerifyReceiptResult,
} from "@rowlatch/core";
import {
  button, codeBlock, dataTable, diffsTable, el, fields, findings, heading, icon, metric, verdictBadge,
} from "../../shared/src/ui.ts";

export type Decision = "approve" | "reject" | "undo";
const date = (value: string) => new Date(value).toLocaleString();

export function queueView(
  records: ProposalRecord[], database: string, selected: string, pick: (id: string) => void,
  decide: (proposal: ProposalRecord, action: Decision) => void, create: () => void,
) {
  const add = button("New proposal", create, "primary", "plus");
  const list = el("section", "card", heading("Proposal airlock", "shield", add));
  const current = records.find((p) => p.id === selected) ?? records.find((p) => p.status === "PENDING") ?? records[0];
  if (!current) {
    list.append(el("p", "empty", "No proposals yet. Submit SQL to preview the affected rows and policy findings."));
    return list;
  }
  const choices = el("div", "choices");
  for (const item of records) {
    const color = {
      BLOCKED: "danger", TOCTOU_ABORTED: "danger", PENDING: "warn", REJECTED: "muted",
      AUTO_APPROVED: "info", APPROVED_COMMITTED: "safe", UNDONE: "info",
    }[item.status];
    const entry = button("", () => pick(item.id), "choice");
    entry.setAttribute("aria-pressed", String(current === item));
    entry.append(el("span", "split", el("span", "badge " + color, item.status), el("small", "", item.source)),
      el("code", "snippet", item.sql),
      el("span", "split", el("span", "snippet", item.actor), el("time", "", date(item.createdAt))));
    choices.append(entry);
  }
  list.append(choices);
  const p = current;
  const actions = el("div", "actions");
  const local = p.databaseName === database && p.dialect === "sqlite";
  if (!local) {
    actions.append(el("p", "warn", "This proposal belongs to a different database or dialect. Open its matching Studio to manage it."));
  } else if (p.status === "PENDING" || p.status === "AUTO_APPROVED") {
    if (p.verdict !== "BLOCK") actions.append(button("Approve & commit", () => decide(p, "approve"), "primary", "check"));
    actions.append(button("Reject", () => decide(p, "reject"), "danger", "close"));
  } else if (p.status === "APPROVED_COMMITTED" && p.reversible && p.rowDiffs.length) {
    actions.append(button("1-click surgical UNDO", () => decide(p, "undo"), "warn", "undo"));
  }

  const info = el("section", "card", heading(p.id, "terminal", verdictBadge(p.verdict)),
    el("div", "pad stack",
      el("div", "metadata", p.actor, " · ", p.databaseName, " · ", date(p.updatedAt)),
      el("pre", "code inset", p.sql),
      el("div", "metrics", metric("Risk score", p.riskScore + "/100"),
        metric("Root rows", p.rootRows, "info"), metric("Cascaded rows", p.cascadeRows, "warn")),
      p.rejectionReason ? el("p", "note danger", p.rejectionReason) : null,
      !p.reversible ? el("p", "note warn", "No surgical undo. " + p.irreversibilityReasons.join(" ")) : null,
      actions.childNodes.length ? actions : null),
    findings(p.findings));
  const detail = el("div", "stack", info,
    el("section", "card", heading("Row diff", "diff"), diffsTable(p.rowDiffs)),
    p.undoSql ? codeBlock("UNDO.sql", p.undoSql) : null,
    el("section", "card", heading("Proposal details", "receipt"),
      el("div", "pad", fields([
        ["Database", p.databaseName], ["Source", p.source], ["Status", p.status],
        ["Approver", p.approver ?? "—"], ["Receipt", p.receiptId ?? "—"], ["SQL SHA-256", p.sqlSha256],
        ["Plan hash", p.planHash], ["Pre-image root", p.preImageRootHash], ["Post-image root", p.postImageRootHash ?? "—"],
      ]))));
  return el("div", "cols sidebar", list, detail);
}

export function schemaView(schema: SchemaCatalog, selected: string, pick: (name: string) => void) {
  const list = el("section", "card", heading("Live schema", "database", el("span", "count", String(schema.tables.length))));
  const table = schema.tables.find((t) => t.name === selected) ??
    schema.tables.find((t) => !schema.foreignKeys.some((fk) => fk.fromTable === t.name)) ?? schema.tables[0];
  if (!table) {
    list.append(el("p", "empty", "This database has no tables."));
    return list;
  }
  const choices = el("div", "choices");
  for (const item of schema.tables) {
    const choose = button("", () => pick(item.name), "choice table-choice");
    choose.setAttribute("aria-pressed", String(item === table));
    choose.append(el("span", "split", el("span", "inline", icon("table"), item.name),
      el("span", "count", `${item.rowCountEstimate ?? "?"} rows`)));
    choices.append(choose);
  }
  list.append(choices);
  const columns = dataTable(["Column", "Type", "Null", "References"], table.columns.map((c) => [
    el("span", c.primaryKey ? "info" : "", c.primaryKey ? icon("key") : null, " " + c.name),
    c.type, c.nullable ? "Yes" : "No",
    schema.foreignKeys.filter((k) => k.fromTable === table.name && k.fromColumn === c.name)
      .map((k) => k.toTable + "." + k.toColumn).join(", ") || "—",
  ]));
  const graph = computeCascadeGraph(schema, table.name);
  const map = el("div", "pad stack", el("div", "inline mono info", icon("table"), graph.rootTable));
  if (!graph.edges.length) map.append(el("p", "", "No tables reference this table."));
  for (const edge of graph.edges) {
    map.append(el("div", "edge",
      el("span", "count", `L${edge.depth}`),
      el("code", "", `${edge.parentTable}.${edge.parentColumn}`), icon("arrow"),
      el("code", "", `${edge.childTable}.${edge.childColumn}`),
      el("span", "badge " + (edge.action === "CASCADE" ? "warn" : "info"), edge.action)));
  }
  if (graph.hasCycle) map.append(el("p", "warn", "A cycle was detected in the foreign keys."));
  if (graph.truncatedAtMaxDepth) map.append(el("p", "warn", "Traversal stopped at the depth limit."));
  if (graph.hasRestrictBlocker) map.append(el("p", "warn", "References may prevent deletion."));
  return el("div", "cols sidebar", list, el("div", "stack",
    el("section", "card", heading(table.name, "table"), columns,
      table.hasTriggers ? el("p", "pad warn", "Triggers · " + table.triggers?.join(", ")) : null),
    el("section", "card", heading("FK cascade map", "branch", el("span", "mono muted", "ON DELETE")), map)));
}

export function ledgerView(
  records: SignedChangeReceipt[], fingerprint: string, publicKey: string,
  verify: (item: SignedChangeReceipt, expectedPrevious?: string) => Promise<VerifyReceiptResult | undefined>,
) {
  const ledger = el("section", "card", heading("Ed25519 receipt ledger", "receipt", el("span", "count", String(records.length))),
    el("div", "pad", fields([["Studio fingerprint", fingerprint], ["Public key", publicKey]])));
  if (!records.length) ledger.append(el("p", "empty", "No signed receipts yet. A committed change or surgical undo will appear here."));
  records.forEach((receipt, index) => {
    const payload = receipt.payload;
    const output = el("div", "verification");
    output.setAttribute("role", "status");
    const check = button("Verify", async () => {
      check.disabled = true;
      try {
        // The server returns at most 100 receipts, newest first. At that
        // boundary the previous chain link may be outside the visible page.
        const previous = records[index + 1]?.payloadSha256 ?? (records.length < 100 ? "GENESIS" : undefined);
        const result = await verify(receipt, previous);
        if (!result) return;
        output.replaceChildren(el("span", result.valid ? "badge safe" : "badge danger", result.valid ? "VALID" : "INVALID"),
          ...result.errors.map((error) => el("p", "danger", error)));
      } finally {
        check.disabled = false;
      }
    }, "", "shield");
    ledger.append(el("article", "ledger-entry pad stack",
      el("div", "split", el("h3", "", payload.receiptId), check),
      el("div", "metadata", payload.status, " · ", payload.actor, " · ", payload.databaseName, " · ", date(payload.createdAt)),
      el("pre", "code inset", payload.sqlPreview),
      fields([["Payload SHA-256", receipt.payloadSha256], ["Previous SHA-256", payload.prevReceiptHash]]),
      output, el("details", "raw", el("summary", "", "Signed receipt JSON ", icon("down")),
        el("pre", "code inset", JSON.stringify(receipt, null, 2)))));
  });
  return ledger;
}
