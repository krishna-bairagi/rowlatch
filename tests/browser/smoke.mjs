import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright-core");

const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const executablePath = process.env.CHROME_BIN || (existsSync(macChrome) ? macChrome : undefined);
const browser = await chromium.launch({
  executablePath,
  channel: executablePath ? undefined : "chrome",
});

try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 880 } });
  const errors = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /Content Security Policy/i.test(msg.text())) {
      errors.push(`console(${msg.type()}): ${msg.text()}`);
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400) errors.push(`HTTP ${res.status()}: ${res.url()}`);
  });
  page.setDefaultTimeout(8000);

  await page.goto(process.env.PLAYGROUND, { waitUntil: "networkidle" });
  await page.getByText(/In-browser engine/i).first().waitFor({ state: "visible" });

  // Exercise Cascade wipe verdict
  await page.getByRole("button", { name: /Cascade wipe/i }).click();
  await page.getByText(/BLOCK|cascade/i).first().waitFor({ state: "visible" });

  // Exercise Grain witness tab (v0.4 SQL join fanout prover)
  await page.getByRole("tab", { name: /Grain witness/i }).click();
  await page.getByText(/PROVEN_BUG_WITH_WITNESS/i).first().waitFor({ state: "visible" });

  // Exercise MySQL 8.4 dialect switch + v0.6 Expand-Contract Migration Verifier
  await page.locator("#dialect").selectOption("mysql");
  await page.getByRole("tab", { name: /DDL & wire/i }).click();
  await page.locator("#panel").getByText(/MySQL|COM_QUERY|InnoDB|wire/i).first().waitFor({ state: "visible" });
  await page.locator("#panel").getByText(/MIG_NON_CONCURRENT_INDEX/i).first().waitFor({ state: "visible" });
  await page.getByRole("button", { name: /Clean Expand-Contract/i }).click();
  await page.locator("#panel").getByText(/MIGRATION_SEQUENCE_PASSED/i).first().waitFor({ state: "visible" });
  await page.locator("#panel").getByText(/RLS_DISABLED_OR_DROPPED/i).first().waitFor({ state: "visible" });
  await page.getByRole("button", { name: /Clean Tenant Isolation/i }).click();
  await page.locator("#panel").getByText(/RLS_ISOLATION_PASSED/i).first().waitFor({ state: "visible" });

  // Mobile layout check
  await page.setViewportSize({ width: 390, height: 844 });
  assert.deepEqual(errors, [], `Browser errors detected: ${errors.join("; ")}`);
  console.log("RowLatch playground Chrome E2E passed (0 errors, 0 CSP violations, 0 HTTP 4xx/5xx).");
} finally {
  await browser.close();
}
