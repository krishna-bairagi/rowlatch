import { evaluateSql } from "./policy.ts";
import type { ProposalRecord, RowLatchPolicy, SchemaCatalog, Verdict } from "./types.ts";

export interface ReplayProposalDelta {
  proposalId: string;
  sqlPreview: string;
  actor: string;
  originalVerdict: Verdict;
  newVerdict: Verdict;
  originalRiskScore: number;
  newRiskScore: number;
  changed: boolean;
  direction: "UNCHANGED" | "STRICTER" | "RELAXED";
  addedFindingCodes: string[];
  removedFindingCodes: string[];
}

export interface PolicyReplayReport {
  totalReplayed: number;
  changedCount: number;
  stricterCount: number;
  relaxedCount: number;
  deltas: ReplayProposalDelta[];
}

const VERDICT_RANK: Record<Verdict, number> = {
  ALLOW: 0,
  HOLD_APPROVAL: 1,
  BLOCK: 2,
};

/**
 * Replays historical proposals from the RowLatch SQLite WAL ledger against a candidate
 * `rowlatch.toml` policy to prove exact verdict & risk deltas before rolling out policy changes.
 */
export function replayProposalsAgainstPolicy(
  proposals: ProposalRecord[],
  candidatePolicy: Partial<RowLatchPolicy>,
  catalog?: SchemaCatalog
): PolicyReplayReport {
  const deltas: ReplayProposalDelta[] = [];
  let changedCount = 0;
  let stricterCount = 0;
  let relaxedCount = 0;

  for (const p of proposals) {
    const ev = evaluateSql(p.sql, {
      dialect: p.dialect,
      catalog,
      policy: candidatePolicy,
      observedRootRows: p.rootRows,
      observedCascadeRows: p.cascadeRows,
    });

    const origRank = VERDICT_RANK[p.verdict];
    const newRank = VERDICT_RANK[ev.verdict];
    const changed = p.verdict !== ev.verdict;
    const direction =
      newRank > origRank ? "STRICTER" : newRank < origRank ? "RELAXED" : "UNCHANGED";

    if (changed) changedCount++;
    if (direction === "STRICTER") stricterCount++;
    if (direction === "RELAXED") relaxedCount++;

    const oldCodes = new Set(p.findings.map((f) => f.code));
    const newCodes = new Set(ev.findings.map((f) => f.code));
    const addedFindingCodes = Array.from(newCodes).filter((c) => !oldCodes.has(c));
    const removedFindingCodes = Array.from(oldCodes).filter((c) => !newCodes.has(c));

    deltas.push({
      proposalId: p.id,
      sqlPreview: p.sql.slice(0, 100),
      actor: p.actor,
      originalVerdict: p.verdict,
      newVerdict: ev.verdict,
      originalRiskScore: p.riskScore,
      newRiskScore: ev.riskScore,
      changed,
      direction,
      addedFindingCodes,
      removedFindingCodes,
    });
  }

  return {
    totalReplayed: proposals.length,
    changedCount,
    stricterCount,
    relaxedCount,
    deltas,
  };
}
