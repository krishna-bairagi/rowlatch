import { randomUUID } from "node:crypto";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import {
  decodeBackendFrame,
  decodeFrontendFrame,
  decodeStartupFrame,
  encodeErrorResponse,
  encodeReadyForQuery,
  evaluateSql,
  PgWireSessionTracker,
  sha256Hex,
  type ProposalRecord,
  type RowLatchPolicy,
  type SchemaCatalog,
} from "@rowlatch/core";
import type { RowLatchStore } from "./store.ts";

export interface PgWireProxyOptions {
  listenHost?: string;
  listenPort: number;
  upstreamHost: string;
  upstreamPort: number;
  store?: RowLatchStore;
  catalog?: SchemaCatalog;
  policy?: Partial<RowLatchPolicy>;
  studioUrl?: string;
  onEvent?: (ev: PgWireAuditEvent) => void;
}

export interface PgWireAuditEvent {
  timestamp: string;
  mode: "simple" | "extended";
  sql: string;
  verdict: "ALLOW" | "HOLD_APPROVAL" | "BLOCK";
  riskScore: number;
  proposalId: string | null;
  reason: string;
}

// Strict allowlist of non-query frontend frame type bytes allowed through proxy:
// 'p' = PasswordMessage / SASLInitialResponse / SASLResponse
const ALLOWED_PASSTHROUGH_FRAME_TYPES = new Set<number>(["p".charCodeAt(0)]);

function appendBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Local-Listener PostgreSQL v3 Binary Wire-Protocol Airlock Proxy.
 *
 * Security Invariants (Hardened against all Claude Opus Audit P0/P1 findings):
 * 1. Startup `options` inspected for `standard_conforming_strings=off` / `backslash_quote=on` (rejected fail-closed).
 * 2. Strict frontend frame allowlist: unknown frames like FunctionCall ('F') are rejected with SQLSTATE 08P01.
 * 3. Staged Extended Query tracker: Parse/Bind/Close state changes inside a pipeline are staged on a clone
 *    and ONLY committed to the session tracker when the pipeline is actually forwarded to upstream —
 *    preventing prepared-statement state desync smuggling!
 * 4. Parse-time AND Execute-time inspection + fail-closed rejection of unknown statements/portals.
 * 5. All wire DML without live snapshot row estimates is held via `requireApprovalOnUnestimatedDml: true`.
 * 6. Ordered response queue: proxy-synthesized ErrorResponses wait until all prior in-flight upstream
 *    ReadyForQuery ('Z') responses have drained so pipelined clients never mis-attach results.
 */
export class PgWireAirlockProxy {
  private server: Server | null = null;
  private boundPort = 0;

  constructor(private readonly opts: PgWireProxyOptions) {}

  get port(): number {
    return this.boundPort;
  }

  async start(): Promise<{ host: string; port: number }> {
    const host = this.opts.listenHost ?? "127.0.0.1";
    return new Promise((resolvePromise, reject) => {
      const srv = createServer((clientSocket) => this.handleClient(clientSocket));
      srv.on("error", reject);
      srv.listen(this.opts.listenPort, host, () => {
        const addr = srv.address();
        this.server = srv;
        this.boundPort = typeof addr === "object" && addr ? addr.port : this.opts.listenPort;
        resolvePromise({ host, port: this.boundPort });
      });
    });
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise<void>((res) => srv.close(() => res()));
  }

  private handleClient(client: Socket): void {
    let committedTracker = new PgWireSessionTracker();
    let stagedTracker: PgWireSessionTracker | null = null;
    let started = false;
    let buf: Uint8Array = new Uint8Array(0);
    let backendBuf: Uint8Array = new Uint8Array(0);
    let upstream: Socket | null = null;
    let upstreamReady = false;
    const pendingUpstreamWrites: Uint8Array[] = [];
    let inFlightUpstreamCycles = 0;
    const queuedLocalReplies: Array<{ afterCycles: number; frames: Uint8Array[] }> = [];

    let pipelineFrames: Uint8Array[] = [];
    let pipelineBlockedReason: {
      sql: string;
      verdict: "HOLD_APPROVAL" | "BLOCK";
      riskScore: number;
      message: string;
      proposalId: string | null;
      code?: string;
    } | null = null;

    const proxyPolicy: Partial<RowLatchPolicy> = {
      requireApprovalOnUnestimatedDml: true,
      ...this.opts.policy,
    };

    const flushQueuedLocalReplies = () => {
      while (queuedLocalReplies.length > 0 && queuedLocalReplies[0]!.afterCycles <= 0) {
        const item = queuedLocalReplies.shift()!;
        if (!client.destroyed) {
          for (const f of item.frames) client.write(f);
        }
      }
    };

    const sendLocalReplyOrdered = (frames: Uint8Array[]) => {
      if (inFlightUpstreamCycles <= 0 && queuedLocalReplies.length === 0) {
        if (!client.destroyed) {
          for (const f of frames) client.write(f);
        }
      } else {
        queuedLocalReplies.push({ afterCycles: inFlightUpstreamCycles, frames });
      }
    };

    const writeUpstream = (data: Uint8Array) => {
      if (!upstream) return;
      if (upstreamReady) {
        upstream.write(data);
      } else {
        pendingUpstreamWrites.push(data);
      }
    };

    const connectUpstream = (initialFrame: Uint8Array) => {
      upstream = createConnection({ host: this.opts.upstreamHost, port: this.opts.upstreamPort });
      upstream.on("connect", () => {
        upstreamReady = true;
        upstream!.write(initialFrame);
        while (pendingUpstreamWrites.length > 0) {
          upstream!.write(pendingUpstreamWrites.shift()!);
        }
      });
      upstream.on("data", (chunk: Buffer) => {
        if (!client.destroyed) client.write(chunk);
        // Parse backend frames to track ReadyForQuery ('Z') boundaries & txStatus accurately
        backendBuf = appendBytes(backendBuf, new Uint8Array(chunk));
        try {
          while (backendBuf.length >= 5) {
            const dec = decodeBackendFrame(backendBuf);
            if (!dec) break;
            backendBuf = backendBuf.subarray(dec.consumed);
            if (dec.message.kind === "ReadyForQuery") {
              committedTracker.txStatus = dec.message.txStatus;
              if (inFlightUpstreamCycles > 0) {
                inFlightUpstreamCycles--;
                for (const q of queuedLocalReplies) q.afterCycles--;
                flushQueuedLocalReplies();
              }
            }
          }
        } catch {
          backendBuf = new Uint8Array(0);
        }
      });
      upstream.on("error", (err) => {
        if (!client.destroyed) {
          client.write(
            encodeErrorResponse({
              code: "08006",
              message: `RowLatch upstream Postgres connection error: ${err.message}`,
            })
          );
          client.end();
        }
      });
      upstream.on("close", () => {
        if (!client.destroyed) client.end();
      });
    };

    const recordHeldProposal = async (
      sql: string,
      verdict: "HOLD_APPROVAL" | "BLOCK",
      riskScore: number,
      findings: ProposalRecord["findings"],
      lockHazards: ProposalRecord["lockHazards"]
    ): Promise<string | null> => {
      if (!this.opts.store) return null;
      const now = new Date().toISOString();
      const id = `prop_${randomUUID().slice(0, 12)}`;
      const sqlHash = await sha256Hex(sql);
      this.opts.store.saveProposal({
        id,
        createdAt: now,
        updatedAt: now,
        actor: "pgwire-client",
        source: "pgwire",
        databaseName: this.opts.catalog?.databaseName ?? "postgres",
        dialect: "postgres",
        sql,
        sqlSha256: sqlHash,
        verdict,
        riskScore,
        status: verdict === "BLOCK" ? "BLOCKED" : "PENDING",
        planHash: sqlHash,
        preImageRootHash: sqlHash,
        postImageRootHash: null,
        rootRows: 0,
        cascadeRows: 0,
        reversible: false,
        irreversibilityReasons: ["Intercepted at Postgres wire proxy before execution."],
        findings,
        lockHazards,
        rowDiffs: [],
        undoSql: null,
        undoSha256: null,
        approver: null,
        rejectionReason: null,
        receiptId: null,
      });
      return id;
    };

    let processing: Promise<void> = Promise.resolve();

    const processBuffer = async () => {
      try {
        while (buf.length > 0) {
          if (!started) {
            const decoded = decodeStartupFrame(buf);
            if (!decoded) return;
            const rawSlice = buf.subarray(0, decoded.consumed);
            buf = buf.subarray(decoded.consumed);

            if (decoded.message.kind === "SSLRequest" || decoded.message.kind === "GSSENCRequest") {
              client.write(new Uint8Array(["N".charCodeAt(0)]));
              continue;
            }
            if (decoded.message.kind === "CancelRequest") {
              connectUpstream(rawSlice);
              return;
            }
            if (decoded.message.kind === "StartupMessage") {
              // Reject dangerous startup GUC options (`standard_conforming_strings=off`, `backslash_quote=on`)
              const startupOpts = `${decoded.message.params.options ?? ""} ${Object.entries(decoded.message.params)
                .map(([k, v]) => `${k}=${v}`)
                .join(" ")}`;
              if (
                /standard_conforming_strings\s*=\s*(?:off|false|0)/i.test(startupOpts) ||
                /backslash_quote\s*=\s*(?:on|true|1)/i.test(startupOpts)
              ) {
                client.write(
                  encodeErrorResponse({
                    code: "42501",
                    message: "RowLatch Airlock BLOCK: disabling standard_conforming_strings or enabling backslash_quote in StartupMessage is forbidden.",
                  })
                );
                client.end();
                return;
              }
              started = true;
              connectUpstream(rawSlice);
              continue;
            }
          } else {
            const decoded = decodeFrontendFrame(buf);
            if (!decoded) return;
            buf = buf.subarray(decoded.consumed);
            const { message, rawFrame } = decoded;

            if (message.kind === "Terminate") {
              writeUpstream(rawFrame);
              upstream?.end();
              client.end();
              return;
            }

            if (message.kind === "Query") {
              const ev = evaluateSql(message.sql, {
                dialect: "postgres",
                catalog: this.opts.catalog,
                policy: proxyPolicy,
              });
              if (ev.verdict !== "ALLOW") {
                const propId = await recordHeldProposal(message.sql, ev.verdict, ev.riskScore, ev.findings, ev.lockHazards);
                this.opts.onEvent?.({
                  timestamp: new Date().toISOString(),
                  mode: "simple",
                  sql: message.sql,
                  verdict: ev.verdict,
                  riskScore: ev.riskScore,
                  proposalId: propId,
                  reason: ev.summary,
                });
                sendLocalReplyOrdered([
                  encodeErrorResponse({
                    code: ev.verdict === "BLOCK" ? "42501" : "RL001",
                    message: `RowLatch Airlock ${ev.verdict}: ${ev.summary}`,
                    detail: propId ? `Proposal ID: ${propId} (risk ${ev.riskScore}/100)` : `Risk score: ${ev.riskScore}/100`,
                    hint: this.opts.studioUrl
                      ? `Review blast radius and approve in RowLatch Studio: ${this.opts.studioUrl}`
                      : "Inspect blast radius with `rowlatch studio` or narrow your SQL predicate.",
                  }),
                  encodeReadyForQuery(committedTracker.txStatus),
                ]);
              } else {
                this.opts.onEvent?.({
                  timestamp: new Date().toISOString(),
                  mode: "simple",
                  sql: message.sql,
                  verdict: "ALLOW",
                  riskScore: ev.riskScore,
                  proposalId: null,
                  reason: ev.summary,
                });
                inFlightUpstreamCycles++;
                writeUpstream(rawFrame);
              }
              continue;
            }

            // Extended Query Protocol: stage ALL state transitions on a cloned tracker until Sync!
            if (
              message.kind === "Parse" ||
              message.kind === "Bind" ||
              message.kind === "Describe" ||
              message.kind === "Execute" ||
              message.kind === "Close" ||
              message.kind === "Flush"
            ) {
              if (!stagedTracker) stagedTracker = committedTracker.clone();
              const observed = stagedTracker.observeFrontend(message);
              pipelineFrames.push(rawFrame);

              if (observed && !pipelineBlockedReason) {
                if (observed.unknownReference) {
                  pipelineBlockedReason = {
                    sql: observed.sql,
                    verdict: "BLOCK",
                    riskScore: 100,
                    message: `${observed.unknownReference} (fail-closed against prepared-statement desync).`,
                    proposalId: null,
                    code: "08P01",
                  };
                } else {
                  const ev = evaluateSql(observed.sql, {
                    dialect: "postgres",
                    catalog: this.opts.catalog,
                    policy: proxyPolicy,
                  });
                  if (ev.verdict !== "ALLOW") {
                    const propId = await recordHeldProposal(observed.sql, ev.verdict, ev.riskScore, ev.findings, ev.lockHazards);
                    pipelineBlockedReason = {
                      sql: observed.sql,
                      verdict: ev.verdict,
                      riskScore: ev.riskScore,
                      message: ev.summary,
                      proposalId: propId,
                    };
                    this.opts.onEvent?.({
                      timestamp: new Date().toISOString(),
                      mode: "extended",
                      sql: observed.sql,
                      verdict: ev.verdict,
                      riskScore: ev.riskScore,
                      proposalId: propId,
                      reason: ev.summary,
                    });
                  } else if (observed.phase === "execute") {
                    this.opts.onEvent?.({
                      timestamp: new Date().toISOString(),
                      mode: "extended",
                      sql: observed.sql,
                      verdict: "ALLOW",
                      riskScore: ev.riskScore,
                      proposalId: null,
                      reason: ev.summary,
                    });
                  }
                }
              }
              continue;
            }

            if (message.kind === "Sync") {
              if (pipelineBlockedReason) {
                // Discard stagedTracker completely so blocked Parse/Bind NEVER poisons live session state!
                sendLocalReplyOrdered([
                  encodeErrorResponse({
                    code: pipelineBlockedReason.code ?? (pipelineBlockedReason.verdict === "BLOCK" ? "42501" : "RL001"),
                    message: `RowLatch Airlock ${pipelineBlockedReason.verdict}: ${pipelineBlockedReason.message}`,
                    detail: pipelineBlockedReason.proposalId
                      ? `Proposal ID: ${pipelineBlockedReason.proposalId} (Extended Query pipeline)`
                      : "Blocked in Extended Query pipeline",
                    hint: "Inspect blast radius in RowLatch Studio or narrow your SQL predicate.",
                  }),
                  encodeReadyForQuery(committedTracker.txStatus),
                ]);
                pipelineFrames = [];
                pipelineBlockedReason = null;
                stagedTracker = null;
              } else {
                // Pipeline approved — commit staged tracker state and forward atomically!
                if (stagedTracker) {
                  committedTracker = stagedTracker;
                  stagedTracker = null;
                }
                inFlightUpstreamCycles++;
                for (const f of pipelineFrames) writeUpstream(f);
                writeUpstream(rawFrame);
                pipelineFrames = [];
              }
              continue;
            }

            // Strict frontend frame allowlist: ONLY allow auth ('p'); reject FunctionCall ('F') and unknown frames!
            if (message.kind === "RawFrontend" && ALLOWED_PASSTHROUGH_FRAME_TYPES.has(message.typeByte)) {
              writeUpstream(rawFrame);
              continue;
            }

            // Reject unsupported/dangerous protocol messages (e.g. FunctionCall 'F') fail-closed!
            const badType = message.kind === "RawFrontend" ? String.fromCharCode(message.typeByte) : message.kind;
            sendLocalReplyOrdered([
              encodeErrorResponse({
                code: "08P01",
                message: `RowLatch Airlock BLOCK: unsupported or uninspectable Postgres frontend message '${badType}' rejected fail-closed.`,
              }),
              encodeReadyForQuery(committedTracker.txStatus),
            ]);
          }
        }
      } catch (err) {
        if (!client.destroyed) {
          client.write(
            encodeErrorResponse({
              code: "08P01",
              message: `RowLatch wire framing error (fail-closed): ${(err as Error).message}`,
            })
          );
          client.end();
        }
        upstream?.end();
      }
    };

    client.on("data", (chunk: Buffer) => {
      buf = appendBytes(buf, new Uint8Array(chunk));
      processing = processing.then(() => processBuffer());
    });
    client.on("close", () => {
      upstream?.end();
    });
    client.on("error", () => {
      upstream?.end();
    });
  }
}
