/**
 * RowLatch v0.5.0 — Deterministic PostgreSQL `EXPLAIN (FORMAT JSON)` Plan-Tree
 * Cost / Seq-Scan / Cartesian / Disk-Spill Guard & OpenTelemetry OTLP/HTTP JSON Exporter.
 *
 * Pure zero-dependency TypeScript (Web Crypto) — runs identically in Bun, Node, and Browser!
 */

import type { SignedChangeReceipt, Verdict } from "./types.ts";

export interface PgExplainNode {
  "Node Type": string;
  "Relation Name"?: string;
  "Alias"?: string;
  "Startup Cost"?: number;
  "Total Cost"?: number;
  "Plan Rows"?: number;
  "Plan Width"?: number;
  "Filter"?: string;
  "Index Cond"?: string;
  "Join Filter"?: string;
  "Sort Space Type"?: string;
  "Sort Space Used"?: number;
  Plans?: PgExplainNode[];
}

export interface PgExplainPolicy {
  maxTotalCost?: number;
  maxSeqScanRows?: number;
  maxNestedLoopRows?: number;
  blockDiskSort?: boolean;
}

export interface PgExplainFinding {
  code:
    | "PG_EXPLAIN_SEQ_SCAN_LARGE_TABLE"
    | "PG_EXPLAIN_TOTAL_COST_EXCEEDED"
    | "PG_EXPLAIN_NESTED_LOOP_BLOWUP"
    | "PG_EXPLAIN_EXTERNAL_DISK_SORT";
  severity: "warn" | "error";
  nodeType: string;
  relation?: string;
  totalCost: number;
  planRows: number;
  message: string;
  remediation: string;
}

export interface PgExplainReport {
  verdict: Verdict;
  rootTotalCost: number;
  maxPlanRows: number;
  seqScanTables: string[];
  findings: PgExplainFinding[];
}

/**
 * Deterministically analyze a PostgreSQL `EXPLAIN (FORMAT JSON)` payload
 * (either `[{ Plan: ... }]` array or a single `{ Plan: ... }` object).
 */
export function analyzePgExplainJson(
  rawExplain: unknown,
  policy: PgExplainPolicy = {}
): PgExplainReport {
  const maxTotalCost = policy.maxTotalCost ?? 100_000;
  const maxSeqScanRows = policy.maxSeqScanRows ?? 50_000;
  const maxNestedLoopRows = policy.maxNestedLoopRows ?? 100_000;
  const blockDiskSort = policy.blockDiskSort ?? false;

  const entry = Array.isArray(rawExplain) ? rawExplain[0] : rawExplain;
  const root: PgExplainNode | undefined =
    entry && typeof entry === "object" && "Plan" in entry
      ? (entry as { Plan: PgExplainNode }).Plan
      : (entry as PgExplainNode | undefined);

  if (!root || typeof root !== "object" || typeof root["Node Type"] !== "string") {
    return {
      verdict: "HOLD_APPROVAL",
      rootTotalCost: 0,
      maxPlanRows: 0,
      seqScanTables: [],
      findings: [],
    };
  }

  const findings: PgExplainFinding[] = [];
  const seqScanTables = new Set<string>();
  let maxPlanRows = 0;

  const walk = (node: PgExplainNode, depth: number): void => {
    if (depth > 64) return;
    const cost = Number(node["Total Cost"] ?? 0);
    const rows = Number(node["Plan Rows"] ?? 0);
    if (Number.isFinite(rows) && rows > maxPlanRows) maxPlanRows = rows;

    if (node["Node Type"] === "Seq Scan" && rows >= maxSeqScanRows) {
      const rel = node["Relation Name"] ?? node["Alias"] ?? "unknown_table";
      seqScanTables.add(rel);
      findings.push({
        code: "PG_EXPLAIN_SEQ_SCAN_LARGE_TABLE",
        severity: "error",
        nodeType: node["Node Type"],
        relation: rel,
        totalCost: cost,
        planRows: rows,
        message: `Full Seq Scan on '${rel}' estimated at ${rows.toLocaleString()} rows (threshold ${maxSeqScanRows.toLocaleString()}).`,
        remediation: `Add a selective B-Tree/GIN index via CREATE INDEX CONCURRENTLY on '${rel}' for the WHERE predicate.`,
      });
    }

    if (node["Node Type"] === "Nested Loop" && rows >= maxNestedLoopRows) {
      findings.push({
        code: "PG_EXPLAIN_NESTED_LOOP_BLOWUP",
        severity: "error",
        nodeType: node["Node Type"],
        totalCost: cost,
        planRows: rows,
        message: `Nested Loop join estimated at ${rows.toLocaleString()} rows (Cartesian / missing join index blowup).`,
        remediation: "Verify join predicate selectivity and add indexes on foreign-key join columns so planner chooses Hash/Merge Join.",
      });
    }

    if (node["Sort Space Type"] === "Disk") {
      findings.push({
        code: "PG_EXPLAIN_EXTERNAL_DISK_SORT",
        severity: blockDiskSort ? "error" : "warn",
        nodeType: node["Node Type"],
        totalCost: cost,
        planRows: rows,
        message: `Sort spilled to external disk (${node["Sort Space Used"] ?? "?"} kB) exceeding work_mem.`,
        remediation: "Add an index matching ORDER BY or narrow the result set before sorting.",
      });
    }

    if (Array.isArray(node.Plans)) {
      for (const child of node.Plans) {
        if (child && typeof child === "object") walk(child, depth + 1);
      }
    }
  };

  walk(root, 0);

  const rootTotalCost = Number(root["Total Cost"] ?? 0);
  if (Number.isFinite(rootTotalCost) && rootTotalCost > maxTotalCost) {
    findings.push({
      code: "PG_EXPLAIN_TOTAL_COST_EXCEEDED",
      severity: "error",
      nodeType: root["Node Type"],
      totalCost: rootTotalCost,
      planRows: Number(root["Plan Rows"] ?? 0),
      message: `Root plan Total Cost (${rootTotalCost.toLocaleString()}) exceeds policy cap (${maxTotalCost.toLocaleString()}).`,
      remediation: "Add covering indexes, partition pruning predicates, or bounded LIMIT clauses before executing in production.",
    });
  }

  const hasErr = findings.some((f) => f.severity === "error");
  const hasWarn = findings.some((f) => f.severity === "warn");

  return {
    verdict: hasErr ? "BLOCK" : hasWarn ? "HOLD_APPROVAL" : "ALLOW",
    rootTotalCost,
    maxPlanRows,
    seqScanTables: Array.from(seqScanTables),
    findings,
  };
}

export interface RowLatchOtlpKeyValue {
  key: string;
  value: { stringValue?: string; intValue?: string };
}

export interface RowLatchOtlpExportRequest {
  resourceSpans: Array<{
    resource: { attributes: RowLatchOtlpKeyValue[] };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: Array<{
        traceId: string;
        spanId: string;
        name: string;
        kind: number;
        startTimeUnixNano: string;
        endTimeUnixNano: string;
        attributes: RowLatchOtlpKeyValue[];
        status: { code: 0 | 1 | 2; message?: string };
      }>;
    }>;
  }>;
}

const enc = new TextEncoder();

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const kvStr = (key: string, v: string): RowLatchOtlpKeyValue => ({ key, value: { stringValue: v } });
const kvInt = (key: string, v: number): RowLatchOtlpKeyValue => ({ key, value: { intValue: String(Math.trunc(v)) } });

const ERROR_STATUSES = new Set(["BLOCKED", "REJECTED", "TOCTOU_ABORTED"]);

/**
 * Export hash-chained RowLatch Signed Change Receipts as OpenTelemetry OTLP/HTTP JSON spans.
 */
export async function buildRowLatchOtlpTracePayload(
  receipts: SignedChangeReceipt[],
  opts: { serviceName?: string; sessionId?: string } = {}
): Promise<RowLatchOtlpExportRequest> {
  const sessionKey = opts.sessionId ?? receipts[0]?.payload.projectHash ?? "rowlatch-session";
  const traceId = (await sha256Hex(`rowlatch.trace:${sessionKey}`)).slice(0, 32);

  const spans = [];
  for (const r of receipts) {
    const p = r.payload;
    const spanId = (await sha256Hex(`rowlatch.span:${p.receiptId}`)).slice(0, 16);
    const ms = Number.isFinite(Date.parse(p.createdAt)) ? Date.parse(p.createdAt) : Date.now();
    const isErr = ERROR_STATUSES.has(p.status) || p.verdict === "BLOCK";
    spans.push({
      traceId,
      spanId,
      name: `rowlatch.db.${p.dialect}`,
      kind: 3,
      startTimeUnixNano: (BigInt(ms) * 1_000_000n).toString(),
      endTimeUnixNano: (BigInt(ms + 1) * 1_000_000n).toString(),
      attributes: [
        kvStr("db.system", p.dialect === "postgres" ? "postgresql" : "sqlite"),
        kvStr("db.name", p.databaseName),
        kvStr("db.statement", p.sqlPreview),
        kvStr("rowlatch.receipt.id", p.receiptId),
        kvStr("rowlatch.verdict", p.verdict),
        kvStr("rowlatch.status", p.status),
        kvStr("rowlatch.actor", p.actor),
        kvInt("rowlatch.root_rows", p.rootRows),
        kvInt("rowlatch.cascade_rows", p.cascadeRows),
        kvStr("rowlatch.plan_hash", p.planHash),
        kvStr("rowlatch.receipt.sha256", r.payloadSha256),
      ],
      status: isErr ? { code: 2 as const, message: `${p.status} (${p.verdict}): ${p.sqlPreview}` } : { code: 1 as const },
    });
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            kvStr("service.name", opts.serviceName ?? "rowlatch-airlock"),
            kvStr("service.version", "0.5.0"),
            kvStr("telemetry.sdk.name", "rowlatch"),
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@rowlatch/core", version: "0.5.0" },
            spans,
          },
        ],
      },
    ],
  };
}
