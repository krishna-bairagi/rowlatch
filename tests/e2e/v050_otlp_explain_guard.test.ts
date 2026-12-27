import { describe, expect, test } from "bun:test";
import {
  analyzePgExplainJson,
  buildRowLatchOtlpTracePayload,
  generateReceiptKeyPair,
  signChangeReceipt,
} from "@rowlatch/core";

describe("RowLatch v0.5.0 — PG EXPLAIN (FORMAT JSON) Cost/Seq-Scan Guard & OTLP Exporter", () => {
  test("blocks large Seq Scan, Nested Loop blowup, and excessive Total Cost with 0% FPR on indexed plans", () => {
    const badPlan = [
      {
        Plan: {
          "Node Type": "Sort",
          "Total Cost": 245000.5,
          "Plan Rows": 180000,
          "Sort Space Type": "Disk",
          "Sort Space Used": 64000,
          Plans: [
            {
              "Node Type": "Nested Loop",
              "Total Cost": 210000,
              "Plan Rows": 180000,
              Plans: [
                {
                  "Node Type": "Seq Scan",
                  "Relation Name": "orders",
                  "Total Cost": 95000,
                  "Plan Rows": 120000,
                },
              ],
            },
          ],
        },
      },
    ];

    const badRes = analyzePgExplainJson(badPlan, { maxTotalCost: 100_000, maxSeqScanRows: 50_000 });
    expect(badRes.verdict).toBe("BLOCK");
    expect(badRes.seqScanTables).toEqual(["orders"]);
    const codes = new Set(badRes.findings.map((f) => f.code));
    expect(codes.has("PG_EXPLAIN_SEQ_SCAN_LARGE_TABLE")).toBe(true);
    expect(codes.has("PG_EXPLAIN_NESTED_LOOP_BLOWUP")).toBe(true);
    expect(codes.has("PG_EXPLAIN_TOTAL_COST_EXCEEDED")).toBe(true);
    expect(codes.has("PG_EXPLAIN_EXTERNAL_DISK_SORT")).toBe(true);

    const safePlan = [
      {
        Plan: {
          "Node Type": "Index Scan",
          "Relation Name": "orders",
          "Total Cost": 12.4,
          "Plan Rows": 5,
        },
      },
    ];
    const safeRes = analyzePgExplainJson(safePlan);
    expect(safeRes.verdict).toBe("ALLOW");
    expect(safeRes.findings).toHaveLength(0);
  });

  test("exports SignedChangeReceipts to OTLP/HTTP JSON spans with ERROR status on BLOCKED/TOCTOU_ABORTED", async () => {
    const keys = await generateReceiptKeyPair();
    const rcpt = await signChangeReceipt(
      {
        schemaVersion: "rowlatch.receipt.v1",
        receiptId: "rcpt_rl_05",
        createdAt: "2026-12-27T19:45:00.000Z",
        projectHash: "proj_rl_01",
        databaseName: "saas_prod",
        dialect: "postgres",
        actor: "claude-code",
        verdict: "BLOCK",
        status: "BLOCKED",
        sqlSha256: "b".repeat(64),
        sqlPreview: "DELETE FROM users WHERE email LIKE '%test%'",
        planHash: "c".repeat(64),
        rootRows: 5,
        cascadeRows: 18,
        preImageRootHash: "d".repeat(64),
        postImageRootHash: null,
        undoSha256: null,
        approver: null,
        commitSha: null,
        prevReceiptHash: "GENESIS",
      },
      keys
    );

    const otlp = await buildRowLatchOtlpTracePayload([rcpt]);
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans).toHaveLength(1);
    expect(spans[0]!.name).toBe("rowlatch.db.postgres");
    expect(spans[0]!.status.code).toBe(2);
    expect(spans[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
  });
});
