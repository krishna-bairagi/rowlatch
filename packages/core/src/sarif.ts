import type { EvaluationResult, Finding, Severity } from "./types.ts";

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

export interface SarifMigrationAuditItem {
  filePath: string;
  evaluation: EvaluationResult;
}

/** Exports RowLatch migration & SQL audit findings as GitHub Code Scanning SARIF 2.1.0. */
export function buildSarifReport(items: SarifMigrationAuditItem[], toolVersion = "0.1.0"): Record<string, unknown> {
  const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string }; help: { text: string } }>();
  const results: Array<Record<string, unknown>> = [];

  for (const item of items) {
    for (const f of item.evaluation.findings) {
      registerRule(ruleMap, f);
      results.push({
        ruleId: f.ruleId,
        level: sarifLevel(f.severity),
        message: {
          text: `${f.message} Remediation: ${f.remediation}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: item.filePath,
              },
              region: {
                startLine: (f.statementIndex ?? 0) + 1,
              },
            },
          },
        ],
        properties: {
          code: f.code,
          severity: f.severity,
          table: f.table ?? null,
          verdict: item.evaluation.verdict,
          riskScore: item.evaluation.riskScore,
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RowLatch",
            version: toolVersion,
            informationUri: "https://github.com/krishna-bairagi/rowlatch",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

function registerRule(
  map: Map<string, { id: string; name: string; shortDescription: { text: string }; help: { text: string } }>,
  f: Finding
): void {
  if (map.has(f.ruleId)) return;
  map.set(f.ruleId, {
    id: f.ruleId,
    name: f.code,
    shortDescription: { text: f.code },
    help: { text: f.remediation },
  });
}
