// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Accessibility scan: runs the @accesslint/core rule engine (the engine behind the
// accesslint plugin's audit_live) inside the served production build, on every screen
// and state, with the mocked IPC of harness.mjs.
//
//   npm run build && ACCESSLINT_CORE=<dir with index.iife.js> node e2e/a11y-scan.mjs
//
// Raw results go to docs/ui/evidence/accesslint-<label>.json. Nothing is suppressed.
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";
import { closeServer, initScript, origin, shots } from "./harness.mjs";

const coreDir = process.env.ACCESSLINT_CORE;
if (!coreDir) throw new Error("set ACCESSLINT_CORE to the @accesslint/core dist directory");
const iife = fs.readFileSync(path.join(coreDir, "index.iife.js"), "utf8");

const browser = await chromium.launch({ executablePath: "/usr/bin/chromium", args: ["--no-sandbox"] });
const results = [];
const outbound = [];

/** Opens the app; unless `stayOnStart`, leaves the start screen the way an operator would. */
async function open(scenario, viewport = { width: 1280, height: 800 }, extra = {}, stayOnStart = false) {
  const ctx = await browser.newContext({ viewport, reducedMotion: "reduce", ...extra });
  const page = await ctx.newPage();
  page.on("request", (r) => { if (!r.url().startsWith(origin) && !r.url().startsWith("data:")) outbound.push(r.url()); });
  await page.addInitScript(initScript(scenario));
  await page.goto(origin);
  await page.locator(".start-screen").waitFor({ timeout: 15000 });
  await page.locator(".startup").waitFor({ state: "detached" }); // the aria-hidden splash fades out first
  if (!stayOnStart) {
    if (scenario === "empty") await page.getByRole("button", { name: "Continue without a project" }).click();
    else await page.getByRole("button", { name: /^Continue with / }).click();
    await page.getByRole("navigation", { name: "Tools" }).waitFor({ timeout: 15000 });
    if (scenario !== "empty") await page.getByRole("button", { name: "Dashboard", exact: true }).click();
  }
  return { ctx, page };
}

async function audit(page, label) {
  // CDP evaluate is not subject to the page's script-src, so the production CSP stays in force.
  if ((await page.evaluate("typeof AccessLint")) === "undefined") await page.evaluate(iife);
  const r = await page.evaluate(() => {
    // eslint-disable-next-line no-undef
    const out = AccessLint.runAudit(document);
    // WCAG 1.4.3 exempts inactive components. A contrast finding on a text inside a
    // disabled control is reported as "exempt" (kept in the JSON), never dropped silently.
    const violations = out.violations.map((v) => {
      let exempt = false;
      if (v.ruleId === "distinguishable/color-contrast") {
        const el = v.selector ? document.querySelector(v.selector) : null;
        exempt = Boolean(el && el.closest("button:disabled, input:disabled, select:disabled, textarea:disabled"));
      }
      return { ...v, exempt };
    });
    return { violations, rulesRun: out.rulesRun ?? null, skipped: out.skippedRules?.length ?? null };
  });
  const real = r.violations.filter((v) => !v.exempt);
  r.exempt = r.violations.length - real.length;
  results.push({ label, ...r });
  console.log(`${real.length === 0 ? "ok  " : "FAIL"} ${label}: ${real.length} violation(s)${r.exempt ? ` (+${r.exempt} exempt: disabled control)` : ""}`);
  for (const v of real) console.log(`       ${v.ruleId} [${v.impact ?? ""}] ${v.selector ?? ""}\n         ${(v.message ?? "").slice(0, 160)}`);
}

const nav = (p, name) => p.getByRole("navigation", { name: "Tools" }).getByRole("button", { name, exact: true }).click();

// Start screen, with and without projects.
{
  const { ctx, page } = await open("project", undefined, {}, true);
  await audit(page, "start-screen");
  await page.getByRole("button", { name: "New project" }).click();
  await page.getByRole("heading", { name: "New project" }).waitFor();
  await audit(page, "start-new-project");
  await ctx.close();
}

// Wizard on the start screen (three steps).
{
  const { ctx, page } = await open("empty", undefined, {}, true);
  await page.getByRole("heading", { name: "Create your first project" }).waitFor();
  await audit(page, "wizard-1-name");
  await page.getByLabel("Project name").fill("Sample engagement");
  await page.getByRole("button", { name: /Create project/ }).click();
  await page.getByLabel("Host name or IP address").waitFor();
  await audit(page, "wizard-2-target");
  await page.getByLabel("Host name or IP address").fill("app.example.test");
  await page.getByRole("button", { name: /Add to scope/ }).click();
  await page.getByLabel("URL to check").waitFor();
  await audit(page, "wizard-3-check");
  await page.getByRole("button", { name: "Check URL" }).click();
  await page.getByRole("status").filter({ hasText: "Allowed" }).waitFor();
  await audit(page, "wizard-3-result");
  await ctx.close();
}

// Dashboard and the WP-2 views.
{
  const { ctx, page } = await open("project");
  await audit(page, "dashboard");
  for (const n of ["Target", "Proxy", "Repeater", "Access", "Decoder", "Comparer", "Logger", "Settings", "Projects", "Agents"]) {
    await nav(page, n);
    await page.waitForTimeout(100);
    await audit(page, `view-${n.toLowerCase().replace(/ /g, "-")}`);
  }
  // Every settings section.
  await nav(page, "Settings");
  const sections = page.getByRole("navigation", { name: "Settings sections" });
  for (const n of ["General", "Kiro models", "Project", "Request limits", "Scope", "Security and privacy", "Integrations", "Data and storage", "Advanced", "About"]) {
    await sections.getByRole("button", { name: n, exact: true }).click();
    await audit(page, `settings-${n.toLowerCase().replace(/[^a-z]+/g, "-")}`);
  }
  await sections.getByRole("button", { name: "Request limits", exact: true }).click();
  await page.locator("#settings-rate").fill("500");
  await page.getByRole("button", { name: "Save settings" }).click();
  await audit(page, "settings-limits-invalid");
  await page.keyboard.press("Control+k");
  await page.getByRole("dialog", { name: "Go to" }).waitFor();
  await audit(page, "command-palette");
  await page.keyboard.press("Escape");
  // Proxy sub-tabs.
  await nav(page, "Proxy");
  for (const t of ["HTTP history", "Match and replace", "Proxy settings"]) {
    await page.getByRole("tab", { name: t }).click();
    await audit(page, `proxy-${t.toLowerCase().replace(/[^a-z]+/g, "-")}`);
  }
  // Kiro panel: chat, then models and access.
  await page.keyboard.press("Control+l");
  await page.getByRole("complementary", { name: "Kiro" }).waitFor();
  await audit(page, "kiro-chat");
  await page.getByRole("button", { name: "Models and access" }).click();
  await audit(page, "kiro-options");
  await ctx.close();
}

// Scope with long values, and at the minimum size.
for (const [vp, tag] of [[{ width: 1280, height: 800 }, "wide"], [{ width: 760, height: 480 }, "min"]]) {
  const { ctx, page } = await open("scoperich", vp);
  await nav(page, "Target");
  await page.getByRole("heading", { level: 1, name: /^Scope/ }).waitFor();
  await audit(page, `scope-rich-${tag}`);
  await ctx.close();
  const s = await open("project", vp);
  await nav(s.page, "Settings");
  await audit(s.page, `settings-${tag}`);
  await s.ctx.close();
}

await browser.close();
closeServer();
const total = results.reduce((n, r) => n + r.violations.filter((v) => !v.exempt).length, 0);
const exempt = results.reduce((n, r) => n + r.exempt, 0);
const stamp = process.env.SCAN_LABEL ?? "run";
fs.writeFileSync(path.join(shots, `accesslint-${stamp}.json`), JSON.stringify({ engine: "@accesslint/core 0.21.0", scans: results.length, total, exempt, outbound, results }, null, 2));
console.log(`\n${results.length} scans, ${total} violation(s) (+${exempt} exempt), ${outbound.length} outbound request(s)`);
process.exit(total === 0 && outbound.length === 0 ? 0 : 1);
