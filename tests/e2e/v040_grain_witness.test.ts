import { describe, expect, test } from "bun:test";
import { analyzeSelectGrain, parseDdlGrainCatalog } from "@rowlatch/core";

const COMMERCE_DDL = `
  CREATE TABLE users (
    user_id INT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL
  );
  CREATE TABLE orders (
    order_id INT PRIMARY KEY,
    user_id INT NOT NULL,
    subtotal_cents INT NOT NULL
  );
  CREATE TABLE payment_attempts (
    attempt_id INT PRIMARY KEY,
    order_id INT NOT NULL,
    status TEXT
  );
  CREATE TABLE web_sessions (
    session_id INT PRIMARY KEY,
    user_id INT NOT NULL
  );
  CREATE TABLE blocked_accounts (
    block_id INT PRIMARY KEY,
    user_id INT
  );
  CREATE TABLE staging_unkeyed (
    raw_id INT,
    payload TEXT
  );
`;

describe("RowLatch v0.4.0 — SQL SELECT Grain, Join-Fanout, Kleene 3VL & 3-Row Witness Prover", () => {
  const catalog = parseDdlGrainCatalog(COMMERCE_DDL);

  test("catches 1:N join-fanout SUM() double-count and synthesizes exact 3-row witness ($100 -> $200)", () => {
    const sql = `
      SELECT SUM(o.subtotal_cents) AS total_rev
      FROM orders o
      LEFT JOIN payment_attempts pa ON o.order_id = pa.order_id
    `;
    const report = analyzeSelectGrain(sql, catalog);
    expect(report.verdict).toBe("PROVEN_BUG_WITH_WITNESS");
    expect(report.joins[0]?.cardinality).toBe("1:N");
    const fanout = report.findings.find((f) => f.code === "GRAIN_FANOUT_AGGREGATION");
    expect(fanout).toBeDefined();
    expect(fanout?.witness?.inflationPct).toBe(100);
    expect(fanout?.witness?.tables.orders).toHaveLength(1);
    expect(fanout?.witness?.tables.payment_attempts).toHaveLength(2);
    expect(fanout?.suggestedCteFix).toContain("GROUP BY order_id");
  });

  test("catches M:N chasm trap between orders and web_sessions joined on non-key user_id", () => {
    const sql = `
      SELECT SUM(o.subtotal_cents)
      FROM orders o
      INNER JOIN web_sessions ws ON o.user_id = ws.user_id
    `;
    const report = analyzeSelectGrain(sql, catalog);
    expect(report.verdict).toBe("PROVEN_BUG_WITH_WITNESS");
    expect(report.joins[0]?.cardinality).toBe("M:N");
    expect(report.findings.some((f) => f.code === "CHASM_TRAP_MN_JOIN")).toBe(true);
  });

  test("catches Galindo-Legaria Kleene 3-valued LEFT JOIN collapse when WHERE filters RHS column", () => {
    const sql = `
      SELECT o.order_id, pa.status
      FROM orders o
      LEFT JOIN payment_attempts pa ON o.order_id = pa.order_id
      WHERE pa.status != 'refunded'
    `;
    const report = analyzeSelectGrain(sql, catalog);
    expect(report.verdict).toBe("PROVEN_BUG_WITH_WITNESS");
    const kleene = report.findings.find((f) => f.code === "KLEENE_OUTER_JOIN_COLLAPSE");
    expect(kleene).toBeDefined();
    expect(kleene?.witness?.kind).toBe("OUTER_JOIN_COLLAPSE");
  });

  test("catches nullable NOT IN (SELECT user_id FROM blocked_accounts) total 0-row wipeout", () => {
    const sql = `
      SELECT u.user_id
      FROM users u
      WHERE u.user_id NOT IN (SELECT user_id FROM blocked_accounts)
    `;
    const report = analyzeSelectGrain(sql, catalog);
    expect(report.verdict).toBe("PROVEN_BUG_WITH_WITNESS");
    const wipe = report.findings.find((f) => f.code === "NULLABLE_NOT_IN_WIPEOUT");
    expect(wipe).toBeDefined();
    expect(wipe?.witness?.kind).toBe("NULLABLE_NOT_IN");
  });

  test("0% FPR negative controls: N:1 lookup join, COUNT(DISTINCT), IS NULL guard, IS NOT NULL subquery & honest UNBOUND_GRAIN_KEY", () => {
    // 1. N:1 lookup join (orders -> users on users.user_id PK) preserves orders grain -> PROVEN_GRAIN_SAFE!
    const safeLookup = analyzeSelectGrain(
      "SELECT SUM(o.subtotal_cents) FROM orders o INNER JOIN users u ON o.user_id = u.user_id",
      catalog
    );
    expect(safeLookup.verdict).toBe("PROVEN_GRAIN_SAFE");
    expect(safeLookup.joins[0]?.cardinality).toBe("N:1");
    expect(safeLookup.findings).toHaveLength(0);

    // 2. COUNT(DISTINCT o.order_id) over 1:N join + IS NULL anti-join guard -> PROVEN_GRAIN_SAFE!
    const safeDistinct = analyzeSelectGrain(
      "SELECT COUNT(DISTINCT o.order_id) FROM orders o LEFT JOIN payment_attempts pa ON o.order_id = pa.order_id WHERE pa.attempt_id IS NULL",
      catalog
    );
    expect(safeDistinct.verdict).toBe("PROVEN_GRAIN_SAFE");
    expect(safeDistinct.findings).toHaveLength(0);

    // 3. NOT IN with explicit IS NOT NULL guard -> PROVEN_GRAIN_SAFE!
    const safeNotIn = analyzeSelectGrain(
      "SELECT u.user_id FROM users u WHERE u.user_id NOT IN (SELECT user_id FROM blocked_accounts WHERE user_id IS NOT NULL)",
      catalog
    );
    expect(safeNotIn.verdict).toBe("PROVEN_GRAIN_SAFE");

    // 4. Table without declared PK/UNIQUE -> honest UNBOUND_GRAIN_KEY (never guesses from *_id!)
    const unbound = analyzeSelectGrain(
      "SELECT SUM(o.subtotal_cents) FROM orders o LEFT JOIN staging_unkeyed s ON o.order_id = s.raw_id",
      catalog
    );
    expect(unbound.verdict).toBe("UNBOUND_GRAIN_KEY");
    expect(unbound.findings.some((f) => f.code === "UNBOUND_GRAIN_KEY")).toBe(true);
  });
});
