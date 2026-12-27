/**
 * RowLatch v0.8.0 — Shared Single-Pass PostgreSQL-Aware SQL State-Machine Lexer.
 *
 * Correctly tracks:
 *   - Single-quoted strings `'...'` with `''` escapes
 *   - E-strings `E'...'` with `\'` backslash escapes
 *   - Double-quoted identifiers `"..."` with `""` escapes
 *   - Dollar-quoted blocks `$tag$...$tag$` (for PL/pgSQL / `DO $$ ... $$` / function bodies)
 *   - `--` single-line comments (capturing waivers ONLY from actual SQL comments, never string literals!)
 *   - Nested `/* ... *\/` block comments (PostgreSQL standard nesting depth)
 *
 * Splits statements ONLY on `;` in the top-level normal state and produces both:
 *   - `code`: statement text with comments stripped (preserving string literals)
 *   - `codeWithoutLiterals`: statement text with comments AND single/dollar-quoted string literals replaced by `'_'`
 *     so attacker text inside `'...'` or `$$...$$` can NEVER forge keywords like `NOT VALID` or `SET search_path`!
 */

export interface LexedSqlStatement {
  code: string;
  codeWithoutLiterals: string;
  precedingComments: string[];
}

export function lexSqlStatements(sql: string): LexedSqlStatement[] {
  const out: LexedSqlStatement[] = [];
  let codeParts: string[] = [];
  let noLitParts: string[] = [];
  let hasCode = false;
  let pendingComments: string[] = [];
  let stmtComments: string[] = [];

  const n = sql.length;
  let i = 0;

  const flushStmt = () => {
    const code = codeParts.join("").trim();
    const codeWithoutLiterals = noLitParts.join("").trim();
    if (code.length > 0) {
      out.push({ code, codeWithoutLiterals, precedingComments: stmtComments });
    }
    codeParts = [];
    noLitParts = [];
    hasCode = false;
    stmtComments = [];
  };

  while (i < n) {
    const ch = sql[i]!;
    const next = i + 1 < n ? sql[i + 1] : "";

    // 1. Line comment `-- ...`
    if (ch === "-" && next === "-") {
      const start = i;
      i += 2;
      while (i < n && sql[i] !== "\n") i++;
      const commentText = sql.slice(start, i);
      if (!hasCode) {
        pendingComments.push(commentText);
      }
      codeParts.push(" ");
      noLitParts.push(" ");
      continue;
    }

    // 2. Nested block comment `/* ... */`
    if (ch === "/" && next === "*") {
      const start = i;
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      const commentText = sql.slice(start, i);
      if (!hasCode) {
        pendingComments.push(commentText);
      }
      codeParts.push(" ");
      noLitParts.push(" ");
      continue;
    }

    // Attach pending comments once real code tokens begin for this statement
    if (!hasCode && ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r" && ch !== ";") {
      hasCode = true;
      if (pendingComments.length > 0) {
        stmtComments = pendingComments;
        pendingComments = [];
      }
    }

    // 3. E'...' escaped string literal
    if ((ch === "E" || ch === "e") && next === "'" && (i === 0 || !/[A-Za-z0-9_$]/.test(sql[i - 1]!))) {
      const start = i;
      i += 2;
      while (i < n) {
        if (sql[i] === "\\") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      codeParts.push(sql.slice(start, i));
      noLitParts.push("'_'");
      continue;
    }

    // 4. Standard single-quoted string literal `'...'`
    if (ch === "'") {
      const start = i;
      i++;
      while (i < n) {
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      codeParts.push(sql.slice(start, i));
      noLitParts.push("'_'");
      continue;
    }

    // 5. Double-quoted identifier `"..."` (kept in both buffers, quotes preserved)
    if (ch === '"') {
      const start = i;
      i++;
      while (i < n) {
        if (sql[i] === '"') {
          if (sql[i + 1] === '"') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      const ident = sql.slice(start, i);
      codeParts.push(ident);
      noLitParts.push(ident);
      continue;
    }

    // 6. Dollar-quoted string `$tag$...$tag$`
    if (ch === "$") {
      const tagMatch = sql.slice(i, i + 64).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        const tag = tagMatch[0]!;
        const start = i;
        const endIdx = sql.indexOf(tag, i + tag.length);
        if (endIdx === -1) {
          i = n;
        } else {
          i = endIdx + tag.length;
        }
        codeParts.push(sql.slice(start, i));
        noLitParts.push("'_'");
        continue;
      }
    }

    // 7. Statement terminator `;` in normal state
    if (ch === ";") {
      flushStmt();
      i++;
      continue;
    }

    // Fast-path scan normal unquoted run in one slice (strictly O(n)!)
    const runStart = i;
    i++;
    while (i < n) {
      const c = sql[i]!;
      if (c === "-" || c === "/" || c === "'" || c === '"' || c === "$" || c === ";" || c === "E" || c === "e") {
        break;
      }
      i++;
    }
    const seg = sql.slice(runStart, i);
    codeParts.push(seg);
    noLitParts.push(seg);
  }

  flushStmt();
  return out;
}
