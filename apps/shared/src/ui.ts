import { lexSql, splitSqlStatements, type Finding, type LockHazard, type RowDiffEntry, type Verdict } from "@rowlatch/core";

type Child = Node | string | null | undefined;

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", ...children: Child[]) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  for (const child of children) if (child != null) node.append(child);
  return node;
}

export function get<T extends HTMLElement = HTMLElement>(id: string) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element #${id}`);
  return node as T;
}

// All paths are application constants. Input and server data are only ever text nodes.
const paths = {
  database: "M4 6a8 3.5 0 1 0 16 0a8 3.5 0 1 0-16 0 M4 6v12a8 3.5 0 0 0 16 0V6 M4 12a8 3.5 0 0 0 16 0",
  reset: "M3 4v6h6 M4 10a8.5 8.5 0 1 1 1.5 7",
  undo: "M9 4 3 10l6 6 M4 10h10a7 7 0 0 1 7 7v3",
  play: "M6 4v16l14-8Z",
  shield: "m12 2 8 3v6q0 7-8 11-8-4-8-11V5Z M8.5 11.5l2.5 2.5 4.5-5",
  hold: "m12 2 8 3v6q0 7-8 11-8-4-8-11V5Z M10 9v5m4-5v5",
  block: "M8 3h8l5 5v8l-5 5H8l-5-5V8z M9 9l6 6m0-6-6 6",
  alert: "M10.5 4a1.7 1.7 0 0 1 3 0L22 19q.5 2-1.5 2h-17q-2 0-1.5-2z M12 9v4m0 3.5v.2",
  terminal: "m4 6 6 6-6 6m9 0h7",
  code: "m7 7-5 5 5 5m10-10 5 5-5 5m-4-13-2 16",
  layers: "m12 3 10 5-10 5L2 8z M2 12l10 5 10-5 M2 16l10 5 10-5",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
  key: "M8 10a6 6 0 1 1 6 6h-2l-2 2H7v3H3v-4z M16 8h.2",
  branch: "M9 2h6v5H9z M3 17h6v5H3z M15 17h6v5h-6z M12 7v5 M6 17v-5h12v5",
  radius: "M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18 M12 7a5 5 0 1 1 0 10 5 5 0 1 1 0-10 M12 11v2",
  diff: "M8 3H4v18h4 M16 3h4v18h-4 M9 8h6m-3-3v6m-3 5h6",
  activity: "M2 12h5l3-9 4 18 3-9h5",
  receipt: "M5 21V3l3 2 4-2 4 2 3-2v18l-3-2-4 2-4-2z M9 10h6m-6 4h4",
  clock: "M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18 M12 7v5l3 2",
  bot: "M6 7h12q2 0 2 2v9q0 2-2 2H6q-2 0-2-2V9q0-2 2-2 M12 7V3H9 M1 12v3m22-3v3 M9 12v3m6-3v3",
  table: "M3 4h18v16H3z M3 9h18 M3 14.5h18 M10 9v11",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  check: "m4 12 5 5L20 6",
  close: "m6 6 12 12M6 18 18 6",
  plus: "M12 4v16M4 12h16",
  copy: "M9 9h12v12H9zM5 15H3V3h12v2",
  list: "M9 5h12M9 12h12M9 19h12M3 5h.5M3 12h.5M3 19h.5",
  signout: "M9 4H4v16h5m0-8h12m-5-5 5 5-5 5",
  user: "M8 8a4 4 0 1 0 8 0 4 4 0 1 0-8 0M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2",
};
export type Icon = keyof typeof paths;

export function svg<K extends keyof SVGElementTagNameMap>(name: K, attrs: Record<string, string>) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

export function icon(name: Icon) {
  const node = svg("svg", { viewBox: "0 0 24 24", class: "icon", "aria-hidden": "true" });
  node.append(svg("path", { d: paths[name] }));
  return node;
}

export function brand(title: string) {
  const mark = svg("svg", { viewBox: "0 0 34 34", class: "mark", "aria-hidden": "true" });
  mark.append(svg("path", {
    d: "M3 8 17 1l14 7-14 7z M3 13l14 7 14-7v5l-14 7-14-7z M3 23l14 7 14-7v4l-14 7-14-7z",
    fill: "currentColor",
  }));
  return el("div", "brand", mark, el("strong", "", "RowLatch"), el("span", "version", "v0.4.0"),
    el("span", "slash", "/"), el("h1", "", title));
}

export function button(label: string, onClick: () => void, cls = "", glyph?: Icon) {
  const node = el("button", cls, glyph ? icon(glyph) : null, label);
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

export function heading(label: string, glyph: Icon, extra?: Child) {
  return el("div", "card-head", el("h2", "", icon(glyph), label), extra);
}

export function tabs<T extends string>(items: [T, string, Icon][], onChange: (key: T) => void) {
  const bar = get("tabs");
  const panel = get("panel");
  bar.setAttribute("role", "tablist");
  panel.setAttribute("role", "tabpanel");
  const nodes = new Map<T, HTMLButtonElement>();
  function select(value: T) {
    for (const [key, tab] of nodes) {
      tab.tabIndex = key === value ? 0 : -1;
      tab.setAttribute("aria-selected", String(key === value));
    }
    const tab = nodes.get(value)!;
    panel.setAttribute("aria-labelledby", tab.id);
    if (bar.scrollWidth > bar.clientWidth) {
      bar.scrollLeft = tab.offsetLeft - bar.offsetLeft - (bar.clientWidth - tab.clientWidth) / 2;
    }
    onChange(value);
  }
  items.forEach(([key, label, glyph], index) => {
    const tab = button(label, () => select(key), "tab", glyph);
    tab.id = "tab-" + key;
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-controls", panel.id);
    tab.addEventListener("keydown", (event) => {
      const next = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: items.length - 1 };
      if (!Object.hasOwn(next, event.key)) return;
      event.preventDefault();
      const value = items[(next[event.key as keyof typeof next] + items.length) % items.length]![0];
      select(value);
      nodes.get(value)!.focus();
    });
    nodes.set(key, tab);
    bar.append(tab);
  });
  return select;
}

export function tone(verdict: Verdict) {
  return verdict === "ALLOW" ? "safe" : verdict === "BLOCK" ? "danger" : "warn";
}

export function verdictBadge(verdict: Verdict) {
  const glyph = verdict === "ALLOW" ? "shield" : verdict === "BLOCK" ? "block" : "hold";
  return el("span", "badge verdict " + tone(verdict), icon(glyph), verdict);
}

export function findings(list: Finding[]) {
  const body = el("div", "findings", el("h3", "", "Policy findings", el("span", "count", String(list.length))));
  if (!list.length) body.append(el("p", "safe", "No policy findings for this input."));
  list.forEach((f, index) => {
    const severity = { critical: "danger", high: "warn", medium: "warn", low: "info", info: "info" }[f.severity];
    const title = f.code.replaceAll("_", " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase())
      .replace(/\b(fk|cte|sql|ddl|dml|orm)\b/g, (c) => c.toUpperCase());
    const item = el("details", "finding",
      el("summary", "", el("span", severity, icon(f.severity === "critical" ? "block" : "alert")),
        title, el("code", "rule", f.ruleId), icon("down")),
      el("div", "explanation", el("p", "", f.message), el("p", "fix", icon("arrow"), el("span", "", f.remediation))));
    item.open = index === 0;
    body.append(item);
  });
  return body;
}

export function codeBlock(title: string, source: string) {
  const copy = button("Copy", async () => {
    try {
      await navigator.clipboard.writeText(source);
      copy.replaceChildren(icon("check"), "Copied");
    } catch {
      copy.textContent = "Copy unavailable";
    }
    setTimeout(() => copy.replaceChildren(icon("copy"), "Copy"), 1800);
  }, "subtle", "copy");
  return el("section", "card", heading(title, "code", copy), el("pre", "code", source));
}

export function dataTable(columns: string[], rows: (string | HTMLElement)[][]) {
  return el("div", "scroll", el("table", "",
    el("thead", "", el("tr", "", ...columns.map((name) => el("th", "", name)))),
    el("tbody", "", ...rows.map((row) => el("tr", "", ...row.map((cell) => el("td", "", cell)))))));
}

export function diffsTable(diffs: RowDiffEntry[]) {
  if (!diffs.length) return el("p", "empty", "No row changes captured.");
  function image(row: RowDiffEntry["before"], changed: string[], cls: string) {
    if (!row) return el("span", "muted", "—");
    const cell = el("div", "row-image");
    for (const [key, value] of Object.entries(row)) {
      cell.append(el("span", changed.includes(key) ? cls : "", key + "=" + JSON.stringify(value)));
    }
    return cell;
  }
  return dataTable(["Table / key", "Operation", "Before", "After"], diffs.map((diff) => [
    el("div", "stack-sm", diff.table, el("span", "muted", diff.pkKey)),
    el("span", diff.op.endsWith("DELETE") ? "danger" : "warn", diff.op),
    image(diff.before, diff.changedColumns, "danger"), image(diff.after, diff.changedColumns, "safe"),
  ]));
}

export function fields(items: [string, string][]) {
  return el("dl", "", ...items.flatMap(([name, value]) => [el("dt", "", name), el("dd", "", value)]));
}

export function metric(name: string, value: string | number, cls = "") {
  return el("div", "metric", el("span", "", name), el("strong", cls, String(value)));
}

// Rewrite only the flagged statement, keeping the rest of the migration intact.
export function rewriteStatement(sql: string, index: number, replacement: string) {
  const tokens = splitSqlStatements(sql)[index]?.tokens;
  const start = tokens?.[0]?.start;
  const end = tokens?.at(-1)?.end;
  if (start === undefined || end === undefined) return sql;
  const suffix = sql.slice(end).replace(/^;/, "");
  return sql.slice(0, start) + replacement + (suffix ? "\n" + suffix : "");
}

export function locks(hazards: LockHazard[], apply: (rewrite: string, index: number) => void) {
  const body = el("section", "card", heading("DDL lock matrix", "lock", el("span", "mono muted", "PostgreSQL 15–18")));
  if (!hazards.length) body.append(el("p", "empty", "No PostgreSQL DDL lock hazards detected."));
  for (const hazard of hazards) {
    const queue = hazard.queueAmplificationRisk;
    const rewrite = hazard.safeRewriteSql;
    body.append(el("div", "pad stack",
      el("h3", "", hazard.title),
      el("div", "metrics",
        metric("Lock tier", hazard.lockTier.replaceAll("_", " "), "warn"),
        metric("Table rewrite", hazard.tableRewrite ? "Yes" : "No", hazard.tableRewrite ? "danger" : "safe"),
        metric("Queued queries (est.)", (queue?.estimatedBlockedQueries ?? 0).toLocaleString(), "warn")),
      el("div", "actions",
        el("span", "badge " + (hazard.blocksReads ? "warn" : "safe"), hazard.blocksReads ? "Reads blocked" : "Reads allowed"),
        el("span", "badge " + (hazard.blocksWrites ? "warn" : "safe"), hazard.blocksWrites ? "Writes blocked" : "Writes allowed")),
      el("p", "", hazard.detail), queue ? el("p", "warn", queue.summary) : null,
      rewrite ? el("pre", "code inset", rewrite) : null,
      rewrite ? button("Apply Safe Expand-Contract SQL", () => apply(rewrite, hazard.statementIndex), "primary", "code") : null));
  }
  return body;
}

// The editable textarea retains native selection, undo, focus and keyboard behavior.
export function editor(input: HTMLTextAreaElement) {
  const mirror = el("pre", "mirror");
  const gutter = el("pre", "gutter");
  for (const part of [mirror, gutter]) part.setAttribute("aria-hidden", "true");
  input.before(gutter, mirror);
  const keywords = /^(?:DELETE|FROM|UPDATE|SET|WHERE|AND|NOT|NULL|OR|ILIKE|LIKE|IN|IS|WITH|SELECT|AS|RETURNING|INSERT|INTO|VALUES|CREATE|INDEX|TABLE|DROP|ALTER|ADD|COLUMN|DEFAULT|CONCURRENTLY|TRUNCATE|CASCADE|LIMIT|ORDER|BY|FALSE|TRUE|ON|JOIN|BEGIN|COMMIT)$/i;
  function scroll() {
    mirror.scrollTop = gutter.scrollTop = input.scrollTop;
    mirror.scrollLeft = input.scrollLeft;
  }
  function paint() {
    const value = input.value;
    const content = document.createDocumentFragment();
    let offset = 0;
    for (const token of lexSql(value)) {
      if (token.start > offset) content.append(el("span", "comment", value.slice(offset, token.start)));
      const cls = token.type === "string" ? "string" : token.type === "number" ? "number"
        : keywords.test(token.raw) ? "keyword" : token.type === "word" ? "identifier" : "";
      content.append(el("span", cls, token.raw));
      offset = token.end;
    }
    content.append(el("span", "comment", value.slice(offset)), "\n");
    mirror.replaceChildren(content);
    const lines = Math.max(3, value.split("\n").length);
    gutter.textContent = Array.from({ length: lines }, (_, i) => i + 1).join("\n") + "\n";
    scroll();
  }
  input.addEventListener("input", paint);
  input.addEventListener("scroll", scroll);
  paint();
  return (value: string) => {
    input.value = value;
    input.scrollTop = input.scrollLeft = 0;
    paint();
  };
}
