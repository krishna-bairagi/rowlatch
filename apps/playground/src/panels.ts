import {
  encodeParse, encodeBind, encodeExecute, encodeSync, encodeErrorResponse, toHexDump,
  decodeFrontendFrame, decodeBackendFrame, SAAS_DEMO_CATALOG,
} from "@rowlatch/core";
import { button, el, findings, heading, icon, metric, svg, tone, verdictBadge } from "../../shared/src/ui.ts";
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

export function wirePanel({ sql, result }: Preview) {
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
