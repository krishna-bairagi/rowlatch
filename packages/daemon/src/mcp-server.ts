import { randomUUID } from "node:crypto";
import {
  compileUndoPlan,
  computeCascadeGraph,
  sha256Hex,
  type ProposalRecord,
  type RowLatchPolicy,
} from "@rowlatch/core";
import type { SqliteAirlockAdapter } from "./sqlite-adapter.ts";
import type { RowLatchStore } from "./store.ts";

export interface McpJsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const MCP_TOOLS = [
  {
    name: "db_schema",
    description: "Inspect live database tables, columns, primary keys, foreign-key ON DELETE CASCADE edges, row counts, and triggers.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "db_query",
    description: "Execute a strictly verified read-only SELECT query. Automatically blocks data-modifying CTEs, volatile functions, and multi-statement mutations.",
    inputSchema: {
      type: "object",
      properties: {
        sql: { type: "string", description: "Read-only SELECT query" },
        max_rows: { type: "number", description: "Max rows to return (default 100)" },
      },
      required: ["sql"],
      additionalProperties: false,
    },
  },
  {
    name: "db_propose_mutation",
    description: "Simulate a SQL write/DDL mutation against a read-only snapshot, compute exact FK cascade blast radius & DDL lock hazards, and return a plan_hash + verdict (ALLOW / HOLD_APPROVAL / BLOCK). Does NOT mutate the database.",
    inputSchema: {
      type: "object",
      properties: {
        sql: { type: "string", description: "SQL DML/DDL statement to propose" },
        actor: { type: "string", description: "Agent identifier (e.g. claude-code, codex)" },
      },
      required: ["sql"],
      additionalProperties: false,
    },
  },
  {
    name: "db_commit_proposal",
    description: "Commit a previously proposed mutation with atomic CAS ToCToU verification. Succeeds ONLY if the proposal is ALLOW (auto-approved) or has been explicitly approved by a human operator in RowLatch Studio/CLI.",
    inputSchema: {
      type: "object",
      properties: {
        proposal_id: { type: "string" },
        plan_hash: { type: "string" },
      },
      required: ["proposal_id", "plan_hash"],
      additionalProperties: false,
    },
  },
  {
    name: "db_undo_mutation",
    description: "Execute a CAS-guarded surgical UNDO for a previously committed reversible mutation without clobbering concurrent writes.",
    inputSchema: {
      type: "object",
      properties: {
        proposal_id: { type: "string" },
      },
      required: ["proposal_id"],
      additionalProperties: false,
    },
  },
];

/**
 * First-class JSON-RPC 2.0 MCP Database Airlock handler.
 * Rejects JSON-RPC batch arrays fail-closed, enforces strict read-only on `db_query`,
 * and requires verified `plan_hash` + human approval for any risky/protected mutation.
 */
export class RowLatchMcpHandler {
  constructor(
    private readonly adapter: SqliteAirlockAdapter,
    private readonly store: RowLatchStore,
    private readonly policy?: Partial<RowLatchPolicy>
  ) {}

  async handleRawJson(rawLine: string): Promise<McpJsonRpcResponse | null> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawLine);
    } catch {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: invalid JSON-RPC payload (fail-closed)." },
      };
    }

    // Fail-closed on JSON-RPC batch smuggling
    if (Array.isArray(parsed)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC batch requests are rejected by RowLatch MCP airlock." },
      };
    }

    if (!parsed || typeof parsed !== "object") {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid JSON-RPC request object." },
      };
    }

    const req = parsed as McpJsonRpcRequest;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: req.id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 envelope." },
      };
    }

    // Notifications (no id) get no response
    if (req.id === undefined && req.method.startsWith("notifications/")) {
      return null;
    }
    const id = req.id ?? null;

    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "rowlatch-mcp-airlock", version: "0.1.0" },
        },
      };
    }

    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
    }

    if (req.method === "tools/call") {
      const name = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
      return this.callTool(id, name, args);
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    };
  }

  private async callTool(
    id: string | number | null,
    name: string,
    args: Record<string, unknown>
  ): Promise<McpJsonRpcResponse> {
    const ok = (payload: unknown, isError = false): McpJsonRpcResponse => ({
      jsonrpc: "2.0",
      id,
      result: {
        isError,
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
      },
    });

    try {
      if (name === "db_schema") {
        const schema = this.adapter.introspectSchema();
        return ok({
          databaseName: schema.databaseName,
          dialect: schema.dialect,
          tables: schema.tables,
          foreignKeys: schema.foreignKeys,
        });
      }

      if (name === "db_query") {
        const sql = String(args.sql ?? "").trim();
        const maxRows = typeof args.max_rows === "number" ? Math.min(500, Math.max(1, args.max_rows)) : 100;
        const res = this.adapter.executeReadOnlyQuery(sql, maxRows);
        if (!res.allowed) {
          return ok(
            {
              blocked: true,
              verdict: res.evaluation.verdict,
              riskScore: res.evaluation.riskScore,
              summary: res.evaluation.summary,
              findings: res.evaluation.findings,
            },
            true
          );
        }
        return ok({ rowCount: res.rows.length, truncated: res.truncated, rows: res.rows });
      }

      if (name === "db_propose_mutation") {
        const sql = String(args.sql ?? "").trim();
        const actor = String(args.actor ?? "mcp-agent");
        const { evaluation, blast, undoPlan } = await this.adapter.previewMutation(sql, this.policy);
        const now = new Date().toISOString();
        const proposalId = `prop_${randomUUID().slice(0, 12)}`;
        const status: ProposalRecord["status"] =
          evaluation.verdict === "ALLOW"
            ? "AUTO_APPROVED"
            : evaluation.verdict === "BLOCK"
            ? "BLOCKED"
            : "PENDING";

        const proposal: ProposalRecord = {
          id: proposalId,
          createdAt: now,
          updatedAt: now,
          actor,
          source: "mcp",
          databaseName: this.adapter.databaseName,
          dialect: "sqlite",
          sql,
          sqlSha256: await sha256Hex(sql),
          verdict: evaluation.verdict,
          riskScore: evaluation.riskScore,
          status,
          planHash: blast.planHash,
          preImageRootHash: blast.preImageRootHash,
          postImageRootHash: undoPlan.postImageRootHash,
          rootRows: blast.rootRowCount,
          cascadeRows: blast.cascadeRowCount,
          reversible: blast.reversible,
          irreversibilityReasons: blast.irreversibilityReasons,
          findings: evaluation.findings,
          lockHazards: evaluation.lockHazards,
          rowDiffs: blast.rowDiffs,
          undoSql: undoPlan.undoSql,
          undoSha256: undoPlan.undoSha256,
          approver: evaluation.verdict === "ALLOW" ? "policy:auto" : null,
          rejectionReason: null,
          receiptId: null,
        };
        this.store.saveProposal(proposal);

        if (status === "BLOCKED") {
          const receipt = await this.store.issueReceipt({
            receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
            createdAt: now,
            databaseName: proposal.databaseName,
            dialect: proposal.dialect,
            actor,
            verdict: "BLOCK",
            status: "BLOCKED",
            sqlSha256: proposal.sqlSha256,
            sqlPreview: sql.slice(0, 160),
            planHash: proposal.planHash,
            rootRows: proposal.rootRows,
            cascadeRows: proposal.cascadeRows,
            preImageRootHash: proposal.preImageRootHash,
            postImageRootHash: null,
            undoSha256: null,
            approver: null,
            commitSha: null,
          });
          proposal.receiptId = receipt.payload.receiptId;
          this.store.saveProposal(proposal);
        }

        return ok(
          {
            proposalId,
            status,
            verdict: evaluation.verdict,
            riskScore: evaluation.riskScore,
            summary: evaluation.summary,
            planHash: blast.planHash,
            rootRows: blast.rootRowCount,
            cascadeRows: blast.cascadeRowCount,
            tableBreakdown: blast.tableBreakdown,
            reversible: blast.reversible,
            findings: evaluation.findings,
            lockHazards: evaluation.lockHazards,
            nextStep:
              status === "AUTO_APPROVED"
                ? `Call db_commit_proposal(proposal_id="${proposalId}", plan_hash="${blast.planHash}")`
                : status === "PENDING"
                ? `Human operator approval required in RowLatch Studio (or out-of-band CLI with operator token) for proposal ${proposalId}.`
                : "Blocked by policy. Narrow the SQL query or fix DDL lock hazards.",
          },
          status === "BLOCKED"
        );
      }

      if (name === "db_commit_proposal") {
        const proposalId = String(args.proposal_id ?? "");
        const planHash = String(args.plan_hash ?? "");
        const proposal = this.store.getProposal(proposalId);
        if (!proposal) {
          return ok({ error: `Proposal '${proposalId}' not found.` }, true);
        }
        if (proposal.planHash !== planHash) {
          return ok({ error: "Plan hash mismatch — refusing commit (fail-closed)." }, true);
        }
        if (proposal.status !== "AUTO_APPROVED") {
          return ok(
            {
              committed: false,
              status: proposal.status,
              error:
                proposal.status === "PENDING"
                  ? `Proposal '${proposalId}' requires explicit human approval (\`rowlatch approve ${proposalId}\` or Studio) before commit.`
                  : `Proposal '${proposalId}' is in state '${proposal.status}' and cannot be committed via MCP.`,
            },
            true
          );
        }

        const commitRes = await this.adapter.commitApprovedMutation(proposal.sql, proposal.planHash);
        const now = new Date().toISOString();
        if (!commitRes.committed) {
          proposal.status = "TOCTOU_ABORTED";
          proposal.updatedAt = now;
          this.store.saveProposal(proposal);
          return ok({ committed: false, abortedReason: commitRes.abortedReason }, true);
        }

        const receipt = await this.store.issueReceipt({
          receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
          createdAt: now,
          databaseName: proposal.databaseName,
          dialect: proposal.dialect,
          actor: proposal.actor,
          verdict: proposal.verdict,
          status: "APPROVED_COMMITTED",
          sqlSha256: proposal.sqlSha256,
          sqlPreview: proposal.sql.slice(0, 160),
          planHash: proposal.planHash,
          rootRows: commitRes.blast.rootRowCount,
          cascadeRows: commitRes.blast.cascadeRowCount,
          preImageRootHash: commitRes.blast.preImageRootHash,
          postImageRootHash: commitRes.undoPlan.postImageRootHash,
          undoSha256: commitRes.undoPlan.undoSha256,
          approver: proposal.approver,
          commitSha: null,
        });

        proposal.status = "APPROVED_COMMITTED";
        proposal.updatedAt = now;
        proposal.rowDiffs = commitRes.blast.rowDiffs;
        proposal.postImageRootHash = commitRes.undoPlan.postImageRootHash;
        proposal.undoSql = commitRes.undoPlan.undoSql;
        proposal.undoSha256 = commitRes.undoPlan.undoSha256;
        proposal.receiptId = receipt.payload.receiptId;
        this.store.saveProposal(proposal);

        return ok({
          committed: true,
          proposalId,
          receiptId: receipt.payload.receiptId,
          rootRows: commitRes.blast.rootRowCount,
          cascadeRows: commitRes.blast.cascadeRowCount,
          reversible: commitRes.undoPlan.reversible,
        });
      }

      if (name === "db_undo_mutation") {
        const proposalId = String(args.proposal_id ?? "");
        const proposal = this.store.getProposal(proposalId);
        if (!proposal || proposal.status !== "APPROVED_COMMITTED") {
          return ok({ undone: false, error: `Proposal '${proposalId}' is not in APPROVED_COMMITTED state.` }, true);
        }
        const catalog = this.adapter.introspectSchema();
        const rootTable = proposal.rowDiffs[0]?.table ?? "";
        const graph = rootTable ? computeCascadeGraph(catalog, rootTable, "DELETE", proposal.rootRows) : null;
        const undoPlan = await compileUndoPlan({
          dialect: "sqlite",
          catalog,
          diffs: proposal.rowDiffs,
          topologicalOrder: graph?.topologicalRestoreOrder ?? [rootTable],
          planHash: proposal.planHash,
          preImageRootHash: proposal.preImageRootHash,
          postImageRootHash: proposal.postImageRootHash,
        });
        const res = await this.adapter.executeSurgicalUndo(proposal.rowDiffs, undoPlan);
        if (!res.undone) {
          return ok({ undone: false, abortedReason: res.abortedReason }, true);
        }
        proposal.status = "UNDONE";
        proposal.updatedAt = new Date().toISOString();
        this.store.saveProposal(proposal);
        return ok({ undone: true, proposalId, restoredRows: res.restoredRows });
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${name}` },
      };
    } catch (err) {
      return ok({ error: (err as Error).message }, true);
    }
  }
}

/** Runs the RowLatch MCP Database Airlock over stdio (newline-delimited JSON-RPC 2.0). */
export async function runMcpStdioServer(
  adapter: SqliteAirlockAdapter,
  store: RowLatchStore,
  policy?: Partial<RowLatchPolicy>
): Promise<void> {
  const handler = new RowLatchMcpHandler(adapter, store, policy);
  const decoder = new TextDecoder();
  let buffer = "";

  const reader = Bun.stdin.stream().getReader();
  while (true) {
    const { done, value: chunk } = await reader.read();
    if (done) break;
    if (!chunk) continue;
    buffer += decoder.decode(chunk, { stream: true });
    let nlIdx: number;
    while ((nlIdx = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nlIdx).trim();
      buffer = buffer.slice(nlIdx + 1);
      if (!line) continue;
      const resp = await handler.handleRawJson(line);
      if (resp) {
        process.stdout.write(JSON.stringify(resp) + "\n");
      }
    }
  }
}
