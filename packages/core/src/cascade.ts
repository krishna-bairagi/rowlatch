import type { CascadeEdgeImpact, CascadeGraphResult, ForeignKeyDef, SchemaCatalog } from "./types.ts";

/**
 * Recursively walks foreign-key constraints starting from `rootTable` to determine
 * transitive ON DELETE / ON UPDATE CASCADE and SET NULL blast-radius impact,
 * plus parent-before-child topological restore ordering for surgical UNDO.sql.
 */
export function computeCascadeGraph(
  catalog: SchemaCatalog,
  rootTable: string,
  operation: "DELETE" | "UPDATE" | "TRUNCATE" = "DELETE",
  rootRowCount: number | null = null,
  maxDepth = 8
): CascadeGraphResult {
  const rootNorm = rootTable.toLowerCase();
  const tableMap = new Map(catalog.tables.map((t) => [t.name.toLowerCase(), t]));
  const edges: CascadeEdgeImpact[] = [];
  const affectedSet = new Set<string>([rootNorm]);
  const childrenByParent = new Map<string, ForeignKeyDef[]>();

  for (const fk of catalog.foreignKeys) {
    const parent = fk.toTable.toLowerCase();
    const list = childrenByParent.get(parent) ?? [];
    list.push(fk);
    childrenByParent.set(parent, list);
  }

  let hasRestrictBlocker = false;
  let hasCycle = false;
  let truncatedAtMaxDepth = false;
  let totalEstimatedCascadeRows = 0;

  interface QueueItem {
    table: string;
    depth: number;
    ancestors: Set<string>;
    parentEstimatedAffected: number | null;
  }

  const queue: QueueItem[] = [
    {
      table: rootNorm,
      depth: 1,
      ancestors: new Set([rootNorm]),
      parentEstimatedAffected: rootRowCount,
    },
  ];

  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur.depth > maxDepth) {
      truncatedAtMaxDepth = true;
      continue;
    }

    const incomingFks = childrenByParent.get(cur.table) ?? [];
    for (const fk of incomingFks) {
      const childNorm = fk.fromTable.toLowerCase();
      const action = operation === "UPDATE" ? fk.onUpdate : fk.onDelete;

      if (action === "RESTRICT" || (action === "NO ACTION" && operation === "DELETE")) {
        hasRestrictBlocker = true;
        edges.push({
          depth: cur.depth,
          parentTable: cur.table,
          parentColumn: fk.toColumn,
          childTable: childNorm,
          childColumn: fk.fromColumn,
          action,
          estimatedRows: 0,
        });
        continue;
      }

      if (action === "CASCADE" || action === "SET NULL" || action === "SET DEFAULT" || operation === "TRUNCATE") {
        const parentMeta = tableMap.get(cur.table);
        const childMeta = tableMap.get(childNorm);
        let estimatedRows: number | null = null;
        if (cur.parentEstimatedAffected !== null && parentMeta?.rowCountEstimate && childMeta?.rowCountEstimate) {
          const ratio = childMeta.rowCountEstimate / Math.max(1, parentMeta.rowCountEstimate);
          estimatedRows = Math.round(cur.parentEstimatedAffected * ratio);
        } else if (operation === "TRUNCATE" && childMeta?.rowCountEstimate !== undefined) {
          estimatedRows = childMeta.rowCountEstimate;
        }

        if (estimatedRows !== null) {
          totalEstimatedCascadeRows += estimatedRows;
        }

        edges.push({
          depth: cur.depth,
          parentTable: cur.table,
          parentColumn: fk.toColumn,
          childTable: childNorm,
          childColumn: fk.fromColumn,
          action: operation === "TRUNCATE" ? "CASCADE" : action,
          estimatedRows,
        });
        affectedSet.add(childNorm);

        if (cur.ancestors.has(childNorm)) {
          hasCycle = true;
          continue;
        }

        if (action === "CASCADE" || operation === "TRUNCATE") {
          const nextAncestors = new Set(cur.ancestors);
          nextAncestors.add(childNorm);
          queue.push({
            table: childNorm,
            depth: cur.depth + 1,
            ancestors: nextAncestors,
            parentEstimatedAffected: estimatedRows,
          });
        }
      }
    }
  }

  const topologicalRestoreOrder = computeTopologicalRestoreOrder(Array.from(affectedSet), catalog.foreignKeys);

  return {
    rootTable: rootNorm,
    operation,
    edges,
    affectedTables: Array.from(affectedSet),
    totalEstimatedCascadeRows,
    hasRestrictBlocker,
    hasCycle,
    truncatedAtMaxDepth,
    topologicalRestoreOrder,
  };
}

/**
 * Computes parent-before-child topological ordering across a set of tables so
 * DELETE rollback restores parent rows before child FK rows (Kahn's algorithm).
 */
export function computeTopologicalRestoreOrder(tables: string[], foreignKeys: ForeignKeyDef[]): string[] {
  const tableSet = new Set(tables.map((t) => t.toLowerCase()));
  const inDegree = new Map<string, number>();
  const adj = new Map<string, Set<string>>();

  for (const t of tableSet) {
    inDegree.set(t, 0);
    adj.set(t, new Set());
  }

  for (const fk of foreignKeys) {
    const parent = fk.toTable.toLowerCase();
    const child = fk.fromTable.toLowerCase();
    if (parent === child) continue;
    if (!tableSet.has(parent) || !tableSet.has(child)) continue;
    const set = adj.get(parent)!;
    if (!set.has(child)) {
      set.add(child);
      inDegree.set(child, (inDegree.get(child) ?? 0) + 1);
    }
  }

  const ready: string[] = [];
  for (const [t, deg] of inDegree.entries()) {
    if (deg === 0) ready.push(t);
  }
  ready.sort();

  const order: string[] = [];
  while (ready.length > 0) {
    const cur = ready.shift()!;
    order.push(cur);
    for (const child of Array.from(adj.get(cur) ?? []).sort()) {
      const next = (inDegree.get(child) ?? 1) - 1;
      inDegree.set(child, next);
      if (next === 0) {
        ready.push(child);
        ready.sort();
      }
    }
  }

  // Append any remaining cycle members deterministically
  for (const t of Array.from(tableSet).sort()) {
    if (!order.includes(t)) order.push(t);
  }
  return order;
}
