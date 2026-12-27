import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import {
  compileUndoPlan,
  computeCascadeGraph,
  evaluateOrmHookCommand,
  evaluateSql,
  parseRowLatchToml,
  replayProposalsAgainstPolicy,
  sha256Hex,
  verifyChangeReceipt,
  type ProposalRecord,
  type RowLatchPolicy,
  type SignedChangeReceipt,
} from "@rowlatch/core";
import type { SqliteAirlockAdapter } from "./sqlite-adapter.ts";
import type { RowLatchStore } from "./store.ts";

export interface StudioServerOptions {
  port?: number;
  host?: string;
  token?: string;
  staticDir?: string;
  policy?: Partial<RowLatchPolicy>;
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

function safeTokenEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

function isAllowedHost(hostHeader: string | null, expectedPort: number): boolean {
  if (!hostHeader) return false;
  const normalized = hostHeader.trim().toLowerCase();
  return (
    normalized === `127.0.0.1:${expectedPort}` ||
    normalized === `localhost:${expectedPort}` ||
    normalized === `[::1]:${expectedPort}` ||
    normalized === "127.0.0.1" ||
    normalized === "localhost"
  );
}

export class RowLatchStudioServer {
  readonly token: string;
  private server: ReturnType<typeof Bun.serve> | null = null;
  private sseClients = new Set<ReadableStreamDefaultController<Uint8Array>>();
  private deciding = false;
  private boundPort = 0;

  constructor(
    private readonly adapter: SqliteAirlockAdapter,
    private readonly store: RowLatchStore,
    private readonly opts: StudioServerOptions = {}
  ) {
    this.token = opts.token ?? randomBytes(24).toString("hex");
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  broadcast(event: string, payload: unknown): void {
    const line = new TextEncoder().encode(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    for (const ctrl of Array.from(this.sseClients)) {
      try {
        ctrl.enqueue(line);
      } catch {
        this.sseClients.delete(ctrl);
      }
    }
  }

  start(): { url: string; port: number; token: string } {
    const requestedPort = this.opts.port ?? 7551;
    const host = this.opts.host ?? "127.0.0.1";
    const staticDir = this.opts.staticDir ? resolve(this.opts.staticDir) : null;

    this.server = Bun.serve({
      hostname: host,
      port: requestedPort,
      fetch: async (req) => this.handleRequest(req, staticDir),
    });

    this.boundPort = this.server.port ?? requestedPort;
    return { url: this.url, port: this.boundPort, token: this.token };
  }

  stop(): void {
    for (const ctrl of Array.from(this.sseClients)) {
      try {
        ctrl.close();
      } catch {
        // ignore
      }
    }
    this.sseClients.clear();
    this.server?.stop(true);
    this.server = null;
  }

  private jsonResponse(data: unknown, status = 200): Response {
    return new Response(JSON.stringify(data, null, 2), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...SECURITY_HEADERS,
      },
    });
  }

  private isAuthorized(req: Request, url: URL): boolean {
    const auth = req.headers.get("authorization");
    if (auth?.startsWith("Bearer ")) {
      return safeTokenEqual(auth.slice(7).trim(), this.token);
    }
    // Allow token query parameter ONLY for EventSource SSE handshake
    if (url.pathname === "/api/events") {
      const qTok = url.searchParams.get("token");
      if (qTok) return safeTokenEqual(qTok, this.token);
    }
    return false;
  }

  private async handleRequest(req: Request, staticDir: string | null): Promise<Response> {
    const url = new URL(req.url);

    // DNS-rebinding Host check
    if (!isAllowedHost(req.headers.get("host"), this.boundPort)) {
      return this.jsonResponse({ error: "Forbidden host header (DNS-rebinding protection)." }, 403);
    }

    // Serve Studio static UI assets
    if (!url.pathname.startsWith("/api/")) {
      if (!staticDir) {
        return new Response("RowLatch Studio API running. Pass staticDir to serve Web UI.", {
          status: 200,
          headers: { "Content-Type": "text/plain; charset=utf-8", ...SECURITY_HEADERS },
        });
      }
      const reqPath = url.pathname === "/" ? "/index.html" : url.pathname;
      const resolved = resolve(staticDir, "." + reqPath);
      if (!resolved.startsWith(staticDir) || !existsSync(resolved)) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      const body = readFileSync(resolved);
      const mime = MIME_TYPES[extname(resolved)] ?? "application/octet-stream";
      return new Response(body, {
        status: 200,
        headers: { "Content-Type": mime, ...SECURITY_HEADERS },
      });
    }

    // Public unauthenticated health check (returns status only, no secrets)
    if (url.pathname === "/api/health" && req.method === "GET") {
      return this.jsonResponse({ ok: true, service: "rowlatch-studio", version: "0.1.0" });
    }

    // Require bearer token for all control/data API endpoints
    if (!this.isAuthorized(req, url)) {
      return this.jsonResponse({ error: "Unauthorized: valid Bearer token required." }, 401);
    }

    // SSE real-time stream
    if (url.pathname === "/api/events" && req.method === "GET") {
      this.server?.timeout(req, 0);
      const clients = this.sseClients;
      let client: ReadableStreamDefaultController<Uint8Array>;
      const stream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          client = ctrl;
          clients.add(ctrl);
          ctrl.enqueue(new TextEncoder().encode(`event: connected\ndata: {"ok":true}\n\n`));
        },
        cancel() {
          clients.delete(client);
        },
      });
      return new Response(stream, {
        status: 200,
        headers: {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
          ...SECURITY_HEADERS,
        },
      });
    }

    // Two Studio tabs can act on the same preview before the SSE event arrives.
    // Keep decisions exclusive across the adapter's async CAS and receipt writes.
    const decision = req.method === "POST" && /^\/api\/proposals\/[^/]+\/(approve|reject|undo)$/.test(url.pathname);
    if (decision && this.deciding) return this.jsonResponse({ error: "A proposal decision is in progress. Refresh and retry." }, 409);
    if (decision) this.deciding = true;
    try {
      if (url.pathname === "/api/schema" && req.method === "GET") {
        const schema = this.adapter.introspectSchema();
        const keyPair = await this.store.getOrCreateKeyPair();
        return this.jsonResponse({
          schema,
          publicKeyHex: keyPair.publicKeyHex,
          keyFingerprint: keyPair.fingerprint,
        });
      }

      if (url.pathname === "/api/proposals" && req.method === "GET") {
        return this.jsonResponse({ proposals: this.store.listProposals(100) });
      }

      if (url.pathname === "/api/propose" && req.method === "POST") {
        const body = (await req.json()) as { sql?: string; actor?: string };
        const sql = String(body.sql ?? "").trim();
        if (!sql) return this.jsonResponse({ error: "Missing sql field." }, 400);
        const actor = String(body.actor ?? "studio-user");

        const { evaluation, blast, undoPlan } = await this.adapter.previewMutation(sql, this.opts.policy);
        const now = new Date().toISOString();
        const id = `prop_${randomUUID().slice(0, 12)}`;
        const status: ProposalRecord["status"] =
          evaluation.verdict === "ALLOW"
            ? "AUTO_APPROVED"
            : evaluation.verdict === "BLOCK"
            ? "BLOCKED"
            : "PENDING";

        const proposal: ProposalRecord = {
          id,
          createdAt: now,
          updatedAt: now,
          actor,
          source: "studio",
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
        this.broadcast("proposal_created", proposal);
        return this.jsonResponse({ proposal, evaluation, blast, undoPlan }, 201);
      }

      const approveMatch = /^\/api\/proposals\/([^/]+)\/approve$/.exec(url.pathname);
      if (approveMatch && req.method === "POST") {
        const id = decodeURIComponent(approveMatch[1]!);
        const body = (await req.json().catch(() => ({}))) as { approver?: string; forceOverrideBlock?: boolean };
        const proposal = this.store.getProposal(id);
        if (!proposal) return this.jsonResponse({ error: "Proposal not found." }, 404);
        if (proposal.status === "BLOCKED" && !body.forceOverrideBlock) {
          return this.jsonResponse(
            { error: "Proposal is hard-BLOCKED by policy. Pass forceOverrideBlock=true for explicit operator override." },
            409
          );
        }
        if (!["PENDING", "AUTO_APPROVED", "BLOCKED"].includes(proposal.status)) {
          return this.jsonResponse({ error: `Proposal already in state ${proposal.status}.` }, 409);
        }

        const approver = String(body.approver ?? "human-operator");
        const commitRes = await this.adapter.commitApprovedMutation(proposal.sql, proposal.planHash);
        const now = new Date().toISOString();

        if (!commitRes.committed) {
          proposal.status = "TOCTOU_ABORTED";
          proposal.updatedAt = now;
          proposal.rejectionReason = commitRes.abortedReason ?? "ToCToU drift detected";
          this.store.saveProposal(proposal);
          this.broadcast("toctou_aborted", proposal);
          return this.jsonResponse({ committed: false, abortedReason: commitRes.abortedReason, proposal }, 409);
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
          approver,
          commitSha: null,
        });

        proposal.status = "APPROVED_COMMITTED";
        proposal.updatedAt = now;
        proposal.approver = approver;
        proposal.rowDiffs = commitRes.blast.rowDiffs;
        proposal.postImageRootHash = commitRes.undoPlan.postImageRootHash;
        proposal.undoSql = commitRes.undoPlan.undoSql;
        proposal.undoSha256 = commitRes.undoPlan.undoSha256;
        proposal.receiptId = receipt.payload.receiptId;
        this.store.saveProposal(proposal);
        this.broadcast("proposal_committed", { proposal, receipt });
        return this.jsonResponse({ committed: true, proposal, receipt });
      }

      const rejectMatch = /^\/api\/proposals\/([^/]+)\/reject$/.exec(url.pathname);
      if (rejectMatch && req.method === "POST") {
        const id = decodeURIComponent(rejectMatch[1]!);
        const body = (await req.json().catch(() => ({}))) as { reason?: string; approver?: string };
        const proposal = this.store.getProposal(id);
        if (!proposal) return this.jsonResponse({ error: "Proposal not found." }, 404);
        if (proposal.status !== "PENDING" && proposal.status !== "AUTO_APPROVED") {
          return this.jsonResponse({ error: `Cannot reject proposal in state '${proposal.status}'.` }, 409);
        }
        const now = new Date().toISOString();
        proposal.status = "REJECTED";
        proposal.updatedAt = now;
        proposal.approver = String(body.approver ?? "human-operator");
        proposal.rejectionReason = String(body.reason ?? "Rejected by operator in Studio");
        this.store.saveProposal(proposal);
        this.broadcast("proposal_rejected", proposal);
        return this.jsonResponse({ rejected: true, proposal });
      }

      const undoMatch = /^\/api\/proposals\/([^/]+)\/undo$/.exec(url.pathname);
      if (undoMatch && req.method === "POST") {
        const id = decodeURIComponent(undoMatch[1]!);
        const proposal = this.store.getProposal(id);
        if (!proposal) return this.jsonResponse({ error: "Proposal not found." }, 404);
        if (proposal.status !== "APPROVED_COMMITTED") {
          return this.jsonResponse({ error: `Cannot undo proposal in state '${proposal.status}'.` }, 409);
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
          return this.jsonResponse({ undone: false, abortedReason: res.abortedReason }, 409);
        }

        const now = new Date().toISOString();
        const receipt = await this.store.issueReceipt({
          receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
          createdAt: now,
          databaseName: proposal.databaseName,
          dialect: proposal.dialect,
          actor: "human-operator",
          verdict: "ALLOW",
          status: "UNDONE",
          sqlSha256: undoPlan.undoSha256,
          sqlPreview: `SURGICAL UNDO of ${proposal.id} (${res.restoredRows} rows)`,
          planHash: proposal.planHash,
          rootRows: proposal.rootRows,
          cascadeRows: proposal.cascadeRows,
          preImageRootHash: proposal.preImageRootHash,
          postImageRootHash: proposal.postImageRootHash,
          undoSha256: undoPlan.undoSha256,
          approver: "human-operator",
          commitSha: null,
        });

        proposal.status = "UNDONE";
        proposal.updatedAt = now;
        this.store.saveProposal(proposal);
        this.broadcast("proposal_undone", { proposal, receipt, restoredRows: res.restoredRows });
        return this.jsonResponse({ undone: true, restoredRows: res.restoredRows, proposal, receipt });
      }

      if (url.pathname === "/api/check-migration" && req.method === "POST") {
        const body = (await req.json()) as { sql?: string; dialect?: "postgres" | "sqlite" };
        const sql = String(body.sql ?? "").trim();
        const catalog = this.adapter.introspectSchema();
        const evaluation = evaluateSql(sql, {
          dialect: body.dialect ?? "postgres",
          catalog,
          policy: this.opts.policy,
        });
        return this.jsonResponse({ evaluation });
      }

      if (url.pathname === "/api/check-hook" && req.method === "POST") {
        const body = (await req.json()) as { command?: string };
        const catalog = this.adapter.introspectSchema();
        const decision = evaluateOrmHookCommand(String(body.command ?? ""), {
          catalog,
          policy: this.opts.policy,
        });
        return this.jsonResponse({ decision });
      }

      if (url.pathname === "/api/replay" && req.method === "POST") {
        const body = (await req.json()) as { policyToml?: string; policy?: Partial<RowLatchPolicy> };
        const candidatePolicy = body.policyToml ? parseRowLatchToml(body.policyToml) : body.policy ?? {};
        const catalog = this.adapter.introspectSchema();
        const proposals = this.store.listProposals(200);
        const report = replayProposalsAgainstPolicy(proposals, candidatePolicy, catalog);
        return this.jsonResponse({ report });
      }

      if (url.pathname === "/api/receipts" && req.method === "GET") {
        return this.jsonResponse({ receipts: this.store.listReceipts(100) });
      }

      if (url.pathname === "/api/receipts/verify" && req.method === "POST") {
        const body = (await req.json()) as { receipt: SignedChangeReceipt; pinnedFingerprint?: string };
        const result = await verifyChangeReceipt(body.receipt, {
          pinnedFingerprint: body.pinnedFingerprint,
        });
        return this.jsonResponse({ result });
      }

      return this.jsonResponse({ error: "Not Found" }, 404);
    } catch (err) {
      return this.jsonResponse({ error: (err as Error).message }, 500);
    } finally {
      if (decision) this.deciding = false;
    }
  }
}
