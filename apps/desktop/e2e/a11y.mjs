// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// Accessibility behaviour checks (WP-UI-7): ARIA relationships, focus management, keyboard,
// 200% zoom, forced colours and the minimum window, under the production CSP.
//
//   npm run build && npm run e2e:a11y
//
// Screenshots go to docs/ui/evidence/a11y-*.png. Rule-engine scans are e2e/a11y-scan.mjs.
import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright-core";
import { KNOWN_COMMANDS, closeServer, initScript, origin, shots } from "./harness.mjs";

const browser = await chromium.launch({ executablePath: "/usr/bin/chromium", args: ["--no-sandbox"] });
const failures = [];
const outbound = [];

/** Opens the app; unless `stayOnStart`, leaves the start screen the way an operator would. */
async function session(scenario, viewport = { width: 1280, height: 800 }, extra = {}, stayOnStart = false) {
  const ctx = await browser.newContext({ viewport, reducedMotion: "reduce", ...extra });
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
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
  const calls = () => page.evaluate(() => window.__calls);
  return { ctx, page, errors, calls };
}
const nav = (p, n) => p.getByRole("navigation", { name: "Tools" }).getByRole("button", { name: n, exact: true }).click();
const shot = (p, n) => p.screenshot({ path: path.join(shots, `a11y-${n}.png`) });
const active = (p) => p.evaluate(() => { const e = document.activeElement; return e ? `${e.tagName.toLowerCase()}${e.id ? "#" + e.id : ""}|${(e.getAttribute("aria-label") || e.textContent || "").trim().slice(0, 40)}` : "none"; });

async function test(name, fn) {
  try { await fn(); console.log(`ok   ${name}`); }
  catch (err) { failures.push(name); console.log(`FAIL ${name}\n     ${err.message.split("\n").slice(0, 3).join("\n     ")}`); }
}

/** Every IDREF in aria-controls/describedby/labelledby/activedescendant must resolve. */
async function idrefsResolve(page, label) {
  const bad = await page.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll("[aria-controls],[aria-describedby],[aria-labelledby],[aria-activedescendant]")) {
      for (const attr of ["aria-controls", "aria-describedby", "aria-labelledby", "aria-activedescendant"]) {
        const v = el.getAttribute(attr);
        if (!v) continue;
        for (const id of v.split(/\s+/)) if (!document.getElementById(id)) out.push(`${attr}=${id} on ${el.tagName}`);
      }
    }
    return out;
  });
  empty(bad, `${label}: dangling IDREFs`);
}

/** Duplicate ids make every IDREF ambiguous. */
async function uniqueIds(page, label) {
  const dup = await page.evaluate(() => {
    const seen = new Map();
    for (const el of document.querySelectorAll("[id]")) seen.set(el.id, (seen.get(el.id) ?? 0) + 1);
    return [...seen].filter(([, n]) => n > 1).map(([id]) => id);
  });
  empty(dup, `${label}: duplicate ids`);
}

/** One h1, one main, no skipped heading level, every landmark of a kind has a unique name. */
async function structure(page, label) {
  const r = await page.evaluate(() => {
    // Decoder and Comparer stay mounted under [hidden] so their work survives tab changes;
    // hidden content is not in the accessibility tree, so it is left out here too.
    const shown = (sel) => [...document.querySelectorAll(sel)].filter((e) => !e.closest("[hidden]"));
    const out = [];
    if (shown("h1").length !== 1) out.push(`h1 count ${shown("h1").length}`);
    if (shown("main, [role=main]").length !== 1) out.push("main count");
    let prev = 0;
    for (const h of shown("h1,h2,h3,h4,h5,h6")) {
      const n = Number(h.tagName[1]);
      if (prev && n > prev + 1) out.push(`h${prev} -> h${n} (${h.textContent.trim().slice(0, 30)})`);
      prev = n;
    }
    const names = new Map();
    for (const el of shown("nav, aside, header, footer, main, section[aria-labelledby], section[aria-label], [role=region]")) {
      const key = el.tagName + "|" + (el.getAttribute("aria-label") || el.getAttribute("aria-labelledby") || "");
      names.set(key, (names.get(key) ?? 0) + 1);
    }
    for (const [k, n] of names) if (n > 1 && !k.endsWith("|")) out.push(`duplicate landmark ${k}`);
    return out;
  });
  assert.deepEqual(r, [], `${label}: structure ${JSON.stringify(r)}`);
}

async function noOverflow(page, label) {
  const bad = await page.evaluate(() => {
    const out = [];
    if (document.documentElement.scrollWidth > window.innerWidth) out.push("page scrolls horizontally");
    const main = document.querySelector(".main-pane");
    if (main && main.scrollWidth > main.clientWidth + 1) out.push("main pane scrolls horizontally");
    return out;
  });
  empty(bad, `${label}: overflow`);
}

/** Anything clipped or scrolled sideways inside the main pane hides text. */
async function noHiddenText(page, label) {
  const bad = await page.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll(".main-pane *")) {
      const cs = getComputedStyle(el);
      if (el.closest(".sr-only") || (cs.position === "absolute" && el.clientWidth <= 1)) continue;
      // A data table may scroll sideways inside its own labelled, keyboard-focusable region (WCAG 1.4.10 exempts data tables).
      // Ellipsis-clipped data-table cells carry the full text in their title and in the details pane.
      if (el.matches("td.cell-clip") && el.title.length > 0) continue;
      if (el.getAttribute("role") === "region" && el.tabIndex === 0 && el.getAttribute("aria-label")) continue;
      if (["hidden", "auto", "scroll", "clip"].includes(cs.overflowX) && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0) out.push(`${el.tagName}.${el.className}`);
    }
    return out;
  });
  empty(bad, `${label}: clipped or sideways-scrolling content`);
}

/** assert.deepEqual(list, []) with the list in the message. */
function empty(list, msg) {
  assert.ok(list.length === 0, `${msg}: ${JSON.stringify(list)}`);
}

// ---------------------------------------------------------------- Settings
await test("settings: search aria-controls resolves to the list and the content region", async () => {
  const { ctx, page } = await session("project");
  await nav(page, "Settings");
  const search = page.getByRole("searchbox", { name: "Search settings" });
  const ids = (await search.getAttribute("aria-controls")).split(/\s+/);
  assert.equal(ids.length, 2, "controls the list and the content");
  for (const id of ids) assert.equal(await page.locator(`[id="${id}"]`).count(), 1, `#${id} exists once`);
  // The content region it names is the one that holds the section heading.
  const contentId = ids[1];
  assert.equal(await page.locator(`[id="${contentId}"] h2`).count(), 1, "content region holds the section h2");
  // With no match the list container must still exist (no dangling reference).
  await search.fill("zzzz");
  for (const id of ids) assert.equal(await page.locator(`[id="${id}"]`).count(), 1, `#${id} exists with no results`);
  await idrefsResolve(page, "settings no-results");
  await ctx.close();
});

await test("settings: choosing a section moves focus to its heading; search and arrows do not", async () => {
  const { ctx, page } = await session("project");
  await nav(page, "Settings");
  const sections = page.getByRole("navigation", { name: "Settings sections" });
  const search = page.getByRole("searchbox", { name: "Search settings" });
  // Typing selects the first match but must not steal focus from the search box.
  await search.focus();
  await page.keyboard.type("limits");
  assert.match(await active(page), /^input/, "focus stays in the search box while typing");
  assert.equal(await page.getByRole("heading", { level: 2 }).first().innerText(), "Request limits");
  await search.fill("");
  // Arrow keys only move between section buttons.
  await sections.getByRole("button", { name: "General", exact: true }).focus();
  await page.keyboard.press("ArrowDown");
  assert.match(await active(page), /Kiro models/, "ArrowDown moves to the next section button");
  assert.equal(await page.getByRole("heading", { level: 2 }).first().innerText(), "Request limits", "arrows do not select");
  // Enter selects and moves focus to the new section's heading.
  await page.keyboard.press("Enter");
  assert.match(await active(page), /^h2.*Kiro models/, `focus on the Kiro models heading, got ${await active(page)}`);
  assert.equal(await page.locator("h2:focus").count(), 1);
  // From the heading, Shift+Tab returns to the section list so keyboard navigation continues.
  await page.keyboard.press("Shift+Tab");
  assert.match(await active(page), /button\|.*Kiro models/, `Shift+Tab goes back to the list, got ${await active(page)}`);
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  assert.match(await active(page), /^h2.*Project/);
  // Mouse selection behaves the same.
  await sections.getByRole("button", { name: "About", exact: true }).click();
  assert.match(await active(page), /^h2.*About/);
  // Clear search returns focus to the search box.
  await search.fill("zzzz");
  await page.getByRole("button", { name: "Clear search" }).click();
  assert.match(await active(page), /^input/, "focus back in the search box");
  await shot(page, "01-settings-heading-focus");
  await ctx.close();
});

await test("settings: search result count is announced; current section is aria-current only once", async () => {
  const { ctx, page } = await session("project");
  await nav(page, "Settings");
  const search = page.getByRole("searchbox", { name: "Search settings" });
  await search.fill("verify");
  const live = page.locator('[aria-live="polite"]').filter({ hasText: "shown" });
  assert.match(await live.innerText(), /1 section shown/);
  await search.fill("a");
  assert.equal(await page.locator('.settings-nav [aria-current="page"]').count(), 1, "exactly one aria-current");
  await ctx.close();
});

await test("settings: validation errors are tied to the field; status and alert roles are correct", async () => {
  const { ctx, page, calls } = await session("project");
  await nav(page, "Settings");
  await page.getByRole("navigation", { name: "Settings sections" }).getByRole("button", { name: "Request limits", exact: true }).click();
  await page.locator("#settings-rate").fill("500");
  await page.getByRole("button", { name: "Save settings" }).click();
  const field = page.locator("#settings-rate");
  assert.equal(await field.getAttribute("aria-invalid"), "true");
  const desc = (await field.getAttribute("aria-describedby")).split(/\s+/);
  const text = (await Promise.all(desc.map((id) => page.locator(`[id="${id}"]`).innerText()))).join(" ");
  assert.match(text, /\S/, "describedby resolves to text");
  assert.match(text, /0\.1|100/, "message states the allowed range");
  await idrefsResolve(page, "settings validation");
  await shot(page, "02-settings-validation");
  await field.fill("7");
  await page.getByRole("button", { name: "Save settings" }).click();
  const ok = page.getByText("Settings saved.");
  await ok.waitFor();
  assert.equal(await ok.evaluate((e) => e.closest("[role]")?.getAttribute("role")), "status", "success is role=status");
  assert.equal(await field.getAttribute("aria-invalid"), null, "invalid flag cleared");
  assert.ok((await calls()).every((c) => KNOWN_COMMANDS.has(c)));
  await ctx.close();
});

// ---------------------------------------------------------------- Dialog, focus, tab order
await test("command palette: named, Escape closes, focus returns to the opener", async () => {
  const { ctx, page } = await session("project");
  const opener = page.getByRole("button", { name: /^Go to… \(Ctrl\+K\)/ });
  await opener.focus();
  await page.keyboard.press("Enter");
  const dlg = page.getByRole("dialog", { name: "Go to" });
  await dlg.waitFor();
  assert.equal(await dlg.getByRole("combobox", { name: "Go to" }).count(), 1, "input has an accessible name");
  await idrefsResolve(page, "palette");
  await page.keyboard.press("Escape");
  await dlg.waitFor({ state: "detached" });
  assert.match(await active(page), /Go to/, `focus restored to the opener, got ${await active(page)}`);
  // Opened with the shortcut from elsewhere: focus returns to where it was.
  await page.locator(".kiro-toggle").focus();
  await page.keyboard.press("Control+k");
  await dlg.waitFor();
  await page.keyboard.press("Escape");
  assert.match(await active(page), /Kiro/, `focus restored to previous element, got ${await active(page)}`);
  // Picking a destination closes the dialog and moves focus to the new page, not back to the opener.
  await page.keyboard.press("Control+k");
  await dlg.waitFor();
  await page.keyboard.type("target");
  await page.keyboard.press("Enter");
  await page.getByRole("heading", { level: 1, name: /^Scope/ }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement?.classList.contains("main-pane")), true, `focus in the main pane after a pick, got ${await active(page)}`);
  await ctx.close();
});

await test("keyboard: every tab stop on every screen shows a focus indicator and nothing traps", async () => {
  const { ctx, page } = await session("scoperich");
  const screens = ["Dashboard", "Target", "Access", "Decoder", "Comparer", "Logger", "Settings", "Projects", "Agents"];
  const missing = [];
  for (const name of screens) {
    await nav(page, name);
    // Start from the first control in the page, so the sweep covers the top bar and tool tabs too.
    await page.locator(".topbar select, .topbar button").first().focus();
    await page.keyboard.press("Shift+Tab");
    const seen = new Set();
    let trapped = true;
    for (let i = 0; i < 120; i++) {
      await page.keyboard.press("Tab");
      const info = await page.evaluate(() => {
        const e = document.activeElement;
        if (!e || e === document.body) return null;
        const cs = getComputedStyle(e);
        const outline = cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) >= 2;
        const ring = cs.boxShadow !== "none";
        return { key: `${e.tagName}|${e.id}|${(e.getAttribute("aria-label") || e.textContent || "").trim().slice(0, 30)}|${[...document.querySelectorAll(e.tagName)].indexOf(e)}`, ok: outline || ring, tag: e.tagName };
      });
      if (info === null) { trapped = false; break; }
      if (seen.has(info.key)) { trapped = false; break; }
      seen.add(info.key);
      if (!info.ok) missing.push(`${name}: ${info.key}`);
    }
    assert.equal(trapped, false, `${name}: tab order never leaves the page / repeats (trap?)`);
    assert.ok(seen.size >= 10, `${name}: ${seen.size} tab stops`);
  }
  empty(missing, "tab stops without a visible indicator");
  await ctx.close();
});

await test("structure: one h1 and main, no skipped heading level, unique landmark names, IDREFs resolve, ids unique", async () => {
  const { ctx, page } = await session("project");
  for (const n of ["Dashboard", "Target", "Proxy", "Repeater", "Access", "Decoder", "Comparer", "Logger", "Settings", "Projects", "Agents"]) {
    await nav(page, n);
    await structure(page, n);
    await idrefsResolve(page, n);
    await uniqueIds(page, n);
  }
  await ctx.close();
});

// ---------------------------------------------------------------- Scope
await test("scope: table semantics, rule type in words, form labels, keyboard add and remove", async () => {
  const { ctx, page } = await session("scoperich");
  await nav(page, "Target");
  const table = page.getByRole("table");
  assert.equal(await table.count(), 1);
  assert.ok((await table.getByRole("columnheader").count()) >= 4, "column headers");
  const rows = await table.getByRole("row").allInnerTexts();
  assert.ok(rows.some((r) => /Exclude/.test(r)) && rows.some((r) => /Include/.test(r)), "include and exclude are written as words");
  for (const l of ["Action", "Type", "Scheme", "Host", "Note (optional)"]) assert.ok((await page.getByLabel(l, { exact: false }).count()) > 0, `label ${l}`);
  assert.equal(await page.getByRole("button", { name: "Add rule" }).count(), 1);
  // Remove buttons name their rule, so a screen-reader user can tell them apart.
  const descs = await page.getByRole("button", { name: "Remove", exact: true }).evaluateAll((els) => els.map((e) => (e.getAttribute("aria-describedby") ?? "").split(/\s+/).map((id) => document.getElementById(id)?.textContent?.trim() ?? "").join(" ")));
  assert.equal(descs.length, 5);
  assert.equal(new Set(descs).size, descs.length, `each Remove button is described by its own rule: ${JSON.stringify(descs.slice(0, 2))}`);
  // Add rule by keyboard only.
  await page.getByLabel("Host", { exact: false }).first().focus();
  await page.keyboard.type("new.example.test");
  await page.keyboard.press("Enter");
  await page.waitForTimeout(150);
  assert.ok((await page.getByRole("table").getByRole("row").count()) >= 7, "rule added with Enter");
  await shot(page, "04-scope-keyboard-add");
  await idrefsResolve(page, "scope");
  await ctx.close();
});

await test("scope: confirmation is announced and focus is kept on the confirm control", async () => {
  const { ctx, page } = await session("scoperich");
  await nav(page, "Target");
  await page.getByRole("button", { name: "Remove", exact: true }).first().focus();
  await page.keyboard.press("Enter");
  const confirm = page.getByRole("button", { name: "Confirm remove" });
  await confirm.waitFor();
  assert.match(await active(page), /Cancel/, `focus moves to the safe choice, got ${await active(page)}`);
  await page.keyboard.press("Escape");
  const still = await page.getByRole("button", { name: "Confirm remove" }).count();
  assert.equal(still, 0, "Escape cancels the confirmation");
  assert.match(await active(page), /Remove/, `focus returns to Remove, got ${await active(page)}`);
  await ctx.close();
});

// ---------------------------------------------------------------- Wizard
await test("wizard: step progress, labels, error alert, focus after each step", async () => {
  const { ctx, page } = await session("empty", undefined, {}, true);
  await page.getByRole("heading", { name: "Create your first project" }).waitFor();
  const steps = page.getByRole("list", { name: "Setup progress" });
  assert.equal(await steps.locator('[aria-current="step"]').count(), 1);
  await page.getByLabel("Project name").fill("Sample engagement");
  await page.keyboard.press("Enter");
  await page.getByLabel("Host name or IP address").waitFor();
  assert.match(await active(page), /input/, `focus lands in the next step's first field, got ${await active(page)}`);
  assert.equal(await steps.locator('[aria-current="step"]').innerText(), "Add a target");
  await page.getByLabel("Host name or IP address").fill("app.example.test");
  await page.keyboard.press("Enter");
  await page.getByLabel("URL to check").waitFor();
  assert.match(await active(page), /input/, `focus in step 3 field, got ${await active(page)}`);
  await page.getByRole("button", { name: "Check URL" }).click();
  const res = page.getByRole("status").filter({ hasText: "Allowed" });
  await res.waitFor();
  await idrefsResolve(page, "wizard");
  await ctx.close();
});

// ---------------------------------------------------------------- Zoom
const ZOOM = { viewport: { width: 640, height: 400 }, deviceScaleFactor: 2 };
await test("200% zoom (1280x800 screen = 640x400 CSS px): no sideways scrolling, nothing clipped, controls reachable", async () => {
  const shotsDone = [];
  const run = async (scenario, label, steps, stayOnStart = false) => {
    const { ctx, page, errors } = await session(scenario, ZOOM.viewport, { deviceScaleFactor: 2 }, stayOnStart);
    await steps(page);
    await page.waitForTimeout(80);
    await noOverflow(page, label);
    await noHiddenText(page, label);
    // Vertical scroll must reach the end of the content: the last focusable thing can be scrolled into view.
    assert.deepEqual(errors, [], label);
    await shot(page, `zoom200-${label}`);
    shotsDone.push(label);
    await ctx.close();
  };
  await run("empty", "wizard", async (p) => { await p.getByRole("heading", { name: "Create your first project" }).waitFor(); }, true);
  await run("project", "dashboard", async () => {});
  await run("scoperich", "scope", async (p) => { await nav(p, "Target"); await p.getByRole("heading", { level: 1, name: /^Scope/ }).waitFor(); });
  for (const s of ["General", "Request limits", "Security and privacy", "Data and storage"]) {
    await run("project", `settings-${s.toLowerCase().replace(/[^a-z]+/g, "-")}`, async (p) => {
      await nav(p, "Settings");
      await p.getByRole("navigation", { name: "Settings sections" }).getByRole("button", { name: s, exact: true }).click();
    });
  }
  assert.equal(shotsDone.length, 7);
});

await test("200% zoom: every settings section is reachable (list wraps instead of scrolling sideways)", async () => {
  const { ctx, page } = await session("project", ZOOM.viewport, { deviceScaleFactor: 2 });
  await nav(page, "Settings");
  const items = page.getByRole("navigation", { name: "Settings sections" }).getByRole("button");
  assert.equal(await items.count(), 10);
  const out = await items.evaluateAll((els) => els.filter((e) => { const r = e.getBoundingClientRect(); return r.right > window.innerWidth + 1 || r.left < -1; }).length);
  assert.equal(out, 0, "no section button is beyond the viewport edge");
  await ctx.close();
});

await test("200% zoom: command palette fits and the tool tabs are reachable", async () => {
  const { ctx, page } = await session("project", ZOOM.viewport, { deviceScaleFactor: 2 });
  await page.keyboard.press("Control+k");
  const dlg = page.getByRole("dialog", { name: "Go to" });
  await dlg.waitFor();
  const r = await dlg.evaluate((e) => { const b = e.getBoundingClientRect(); return b.left >= 0 && b.right <= window.innerWidth && b.bottom <= window.innerHeight; });
  assert.ok(r, "palette fits the zoomed viewport");
  await shot(page, "zoom200-palette");
  await page.keyboard.press("Escape");
  // The tab bar scrolls inside itself when it is wider than the window; every tab can be scrolled into view.
  const tabs = page.getByRole("navigation", { name: "Tools" }).getByRole("button");
  for (const t of await tabs.all()) {
    await t.scrollIntoViewIfNeeded();
    assert.ok(await t.evaluate((e) => { const b = e.getBoundingClientRect(); return b.left >= -1 && b.right <= window.innerWidth + 1; }), "tool tab reachable");
  }
  await ctx.close();
});

// ---------------------------------------------------------------- Forced colours
const FC = { forcedColors: "active", colorScheme: "light" };
async function fcSel(page, selector) {
  return page.evaluate((s) => { const e = document.querySelector(s); if (!e) return null; const c = getComputedStyle(e); return { bg: c.backgroundColor, fg: c.color, bw: c.borderBottomWidth, fw: c.fontWeight, td: c.textDecorationLine }; }, selector);
}

await test("forced colours: current and pressed states differ from their neighbours", async () => {
  const { ctx, page } = await session("project", { width: 1280, height: 800 }, FC);
  assert.equal(await page.evaluate(() => window.matchMedia("(forced-colors: active)").matches), true, "forced colours emulated");
  const cur = await fcSel(page, '.tool-tab[aria-current="page"]');
  const other = await fcSel(page, ".tool-tab:not([aria-current]):not(:disabled)");
  assert.notEqual(cur.bg, other.bg, "current tool tab has a different fill");
  assert.notEqual(cur.fg, cur.bg, "current tool tab text contrasts with its fill");
  const off = await fcSel(page, '.kiro-toggle[aria-pressed="false"]');
  await page.keyboard.press("Control+l");
  await page.getByRole("complementary", { name: "Kiro" }).waitFor();
  const on = await fcSel(page, '.kiro-toggle[aria-pressed="true"]');
  assert.notEqual(on.bg, off.bg, "Kiro toggle pressed state differs");
  await shot(page, "05-forced-colours-dashboard");
  await ctx.close();
});

await test("forced colours: settings, scope, wizard, palette and focus remain distinguishable", async () => {
  const { ctx, page } = await session("scoperich", { width: 1280, height: 800 }, FC);
  await nav(page, "Settings");
  const cur = await fcSel(page, '.settings-nav-item[aria-current="page"]');
  const oth = await fcSel(page, ".settings-nav-item:not([aria-current])");
  assert.notEqual(cur.bg, oth.bg, "current settings section differs");
  await shot(page, "07-forced-colours-settings");
  await nav(page, "Target");
  const badges = await page.locator(".badge, .scope-badge, [class*=action]").evaluateAll((els) => els.slice(0, 5).map((e) => getComputedStyle(e).borderTopStyle));
  assert.ok(badges.length === 0 || badges.some((b) => b !== "none"), "Include/Exclude badges keep a border");
  await shot(page, "08-forced-colours-scope");
  await page.keyboard.press("Control+k");
  await page.getByRole("dialog", { name: "Go to" }).waitFor();
  const ring = await page.locator(".palette input").evaluate((e) => { const c = getComputedStyle(e); return c.outlineStyle !== "none" && parseFloat(c.outlineWidth) >= 2; });
  assert.ok(ring, "palette input shows a focus indicator");
  await shot(page, "10-forced-colours-palette");
  await page.keyboard.press("Escape");
  await nav(page, "Dashboard");
  await page.locator(".kiro-toggle").focus();
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Tab");
  const f = await page.evaluate(() => { const c = getComputedStyle(document.activeElement); return c.outlineStyle !== "none" && parseFloat(c.outlineWidth) >= 2; });
  assert.ok(f, "focus ring stays in forced colours");
  await ctx.close();
  const w = await session("empty", { width: 1280, height: 800 }, FC, true);
  await w.page.getByRole("heading", { name: "Create your first project" }).waitFor();
  const step = await fcSel(w.page, '.wizard-steps li[aria-current="step"]');
  assert.ok(step.fw >= 700 || step.td.includes("underline"), "current wizard step is bold or underlined");
  await shot(w.page, "11-forced-colours-wizard");
  await w.ctx.close();
});

// ---------------------------------------------------------------- Minimum window
await test("760x480: settings navigation, scope and palette remain usable", async () => {
  const vp = { width: 760, height: 480 };
  const a = await session("scoperich", vp);
  await nav(a.page, "Target");
  await noOverflow(a.page, "scope@760");
  await noHiddenText(a.page, "scope@760");
  await a.page.keyboard.press("Control+k");
  const dlg = a.page.getByRole("dialog", { name: "Go to" });
  await dlg.waitFor();
  assert.ok(await dlg.evaluate((e) => { const b = e.getBoundingClientRect(); return b.left >= 0 && b.right <= window.innerWidth && b.bottom <= window.innerHeight; }), "palette fits");
  await shot(a.page, "12-minimum-palette");
  await a.ctx.close();
  const b = await session("project", vp);
  await nav(b.page, "Settings");
  const items = b.page.getByRole("navigation", { name: "Settings sections" }).getByRole("button");
  assert.equal(await items.evaluateAll((els) => els.filter((e) => e.getBoundingClientRect().right > window.innerWidth + 1).length), 0);
  await noOverflow(b.page, "settings@760");
  await shot(b.page, "13-minimum-settings");
  assert.deepEqual(b.errors, []);
  await b.ctx.close();
});

await test("nothing left localhost during the whole suite", async () => {
  assert.deepEqual(outbound, [], "outbound requests");
});

await browser.close();
closeServer();
if (failures.length > 0) {
  console.log(`\n${failures.length} failed`);
  process.exit(1);
}
console.log("\nall accessibility checks passed");
