// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
// UI verification: drives the built frontend in the system Chromium with the Tauri
// IPC replaced by local fixtures. Checks behaviour, console, layout overflow and
// that no request leaves localhost, then saves screenshots as evidence.
//
//   npm run build && npm run e2e
//
// Nothing here talks to a real backend or any network host.
import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright-core";
import { KNOWN_COMMANDS, closeServer, initScript, origin, shots } from "./harness.mjs";

const browser = await chromium.launch({ executablePath: "/usr/bin/chromium", args: ["--no-sandbox"] });
const failures = [];
let outbound = [];

/** Opens the app; unless `stayOnStart`, leaves the start screen the way an operator would. */
async function session(scenario, viewport = { width: 1280, height: 800 }, stayOnStart = false) {
  const ctx = await browser.newContext({ viewport, reducedMotion: "reduce" });
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("request", (r) => {
    if (!r.url().startsWith(origin) && !r.url().startsWith("data:")) outbound.push(r.url());
  });
  await page.addInitScript(initScript(scenario));
  await page.goto(origin);
  await page.locator(".start-screen").waitFor({ timeout: 15000 });
  if (!stayOnStart) {
    const resume = page.getByRole("button", { name: /^Continue with / });
    if (scenario === "empty") await page.getByRole("button", { name: "Continue without a project" }).click();
    else await resume.click();
    await page.getByRole("navigation", { name: "Tools" }).waitFor({ timeout: 15000 });
    if (scenario !== "empty") await page.getByRole("button", { name: "Dashboard", exact: true }).click();
  }
  return { ctx, page, errors };
}

async function shot(page, name) {
  await page.screenshot({ path: path.join(shots, `${name}.png`) });
}

async function noOverflow(page, label) {
  const bad = await page.evaluate(() => {
    const out = [];
    if (document.documentElement.scrollWidth > window.innerWidth) out.push("page scrolls horizontally");
    const main = document.querySelector(".main-pane");
    if (main && main.scrollWidth > main.clientWidth + 1) out.push("main pane overflows");
    return out;
  });
  assert.deepEqual(bad, [], `${label}: layout overflow`);
}

/** Every control must have a name a screen reader can announce. */
async function allNamed(page, label) {
  const unnamed = await page.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll("button, input, select, textarea, [role=separator], [role=tab]")) {
      if (el.type === "hidden") continue;
      const labelled = el.getAttribute("aria-label") || el.getAttribute("aria-labelledby") || el.getAttribute("title");
      const viaLabel = el.id && document.querySelector(`label[for="${el.id}"]`);
      const wrapped = el.closest("label");
      const text = (el.textContent || "").trim();
      if (!(labelled || viaLabel || wrapped || text)) out.push(el.outerHTML.slice(0, 80));
    }
    return out;
  });
  assert.deepEqual(unnamed, [], `${label}: unnamed controls`);
}

async function test(name, fn) {
  try {
    await fn();
    console.log(`ok   ${name}`);
  } catch (err) {
    failures.push(name);
    console.log(`FAIL ${name}\n     ${err.message.split("\n")[0]}`);
  }
}

await test("first launch: start screen creates a project, adds scope, checks a URL", async () => {
  const { ctx, page, errors } = await session("empty", undefined, true);
  await page.getByRole("heading", { name: "Create your first project" }).waitFor();
  await shot(page, "01-onboarding-name");
  await page.getByLabel("Project name").fill("Sample engagement");
  await page.getByRole("button", { name: /Create project/ }).click();
  await page.getByLabel("Host name or IP address").waitFor();
  await page.getByLabel("Host name or IP address").fill("app.example.test");
  await shot(page, "02-onboarding-target");
  await page.getByRole("button", { name: /Add to scope/ }).click();
  await page.getByLabel("URL to check").waitFor();
  await page.getByRole("button", { name: "Check URL" }).click();
  await page.getByRole("status").filter({ hasText: "Allowed" }).waitFor();
  await shot(page, "03-onboarding-check");
  await page.getByRole("button", { name: "Start" }).click();
  await page.getByRole("heading", { level: 1, name: /^Scope/ }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Target", exact: true }).getAttribute("aria-current"), "page");
  await noOverflow(page, "onboarding");
  assert.deepEqual(errors, [], errors.join(" | "));
  await ctx.close();
});

await test("dashboard and project views render without console errors", async () => {
  const { ctx, page, errors } = await session("project");
  await page.getByRole("heading", { name: "Dashboard" }).waitFor();
  await page.getByText("Targets in scope").waitFor();
  await shot(page, "04-dashboard");
  for (const [name, file] of [["Target", "05-target"], ["Proxy", "05b-proxy"], ["Repeater", "05c-repeater"], ["Access", "05c2-access"], ["Decoder", "05d-decoder"], ["Comparer", "05e-comparer"], ["Logger", "05f-logger"], ["Settings", "06-settings"], ["Projects", "07-projects"], ["Agents", "08-agents"]]) {
    await page.getByRole("button", { name, exact: true }).click();
    await page.waitForTimeout(100);
    await noOverflow(page, name);
    await allNamed(page, name);
    await shot(page, file);
  }
  assert.deepEqual(errors, []);
  await ctx.close();
});

await test("settings: sections, search, validation, save, keyboard, no overflow", async () => {
  const { ctx, page, errors } = await session("project");
  const nav = page.getByRole("navigation", { name: "Tools" });
  await nav.getByRole("button", { name: "Settings", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: /^Settings/ }).waitFor();
  const sections = page.getByRole("navigation", { name: "Settings sections" });
  const names = ["General", "Kiro models", "Project", "Request limits", "Scope", "Security and privacy", "Integrations", "Data and storage", "Advanced", "About"];
  let i = 0;
  for (const n of names) {
    await sections.getByRole("button", { name: n, exact: true }).click();
    await page.getByRole("heading", { level: 2, name: n, exact: true }).waitFor();
    assert.equal(await sections.getByRole("button", { name: n, exact: true }).getAttribute("aria-current"), "page");
    await noOverflow(page, `settings/${n}`);
    await allNamed(page, `settings/${n}`);
    await shot(page, `19-settings-${String(++i).padStart(2, "0")}-${n.toLowerCase().replace(/[^a-z]+/g, "-")}`);
  }
  // Security section carries the agent-access warning and no build-constant traffic claim.
  await sections.getByRole("button", { name: "Security and privacy", exact: true }).click();
  const security = await page.locator(".main-pane").innerText();
  assert.match(security, /do not sandbox Claude Code/);
  assert.doesNotMatch(security, /build constant|Not available yet/);
  // Validation uses the documented ranges and is announced.
  await sections.getByRole("button", { name: "Request limits", exact: true }).click();
  await page.locator("#settings-rate").fill("500");
  await page.getByRole("button", { name: "Save settings" }).click();
  assert.equal(await page.locator("#settings-rate").getAttribute("aria-invalid"), "true");
  await shot(page, "20-settings-validation");
  await page.locator("#settings-rate").fill("7");
  await page.getByRole("button", { name: "Save settings" }).click();
  await page.getByText("Settings saved.").waitFor();
  // Search narrows the list.
  const search = page.getByRole("searchbox", { name: "Search settings" });
  await search.fill("verify");
  assert.equal(await sections.getByRole("button").count(), 1);
  await search.fill("zzzz");
  await page.getByText("No settings match").waitFor();
  await search.fill("");
  // Arrow keys move between sections.
  await sections.getByRole("button", { name: "General", exact: true }).focus();
  await page.keyboard.press("ArrowDown");
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), "Kiro models");
  const ring = await page.evaluate(() => {
    const cs = getComputedStyle(document.activeElement);
    return { style: cs.outlineStyle, width: parseFloat(cs.outlineWidth) };
  });
  assert.ok(ring.style !== "none" && ring.width >= 2, "focused section button shows a focus ring");
  assert.deepEqual(errors, [], errors.join(" | "));
  await ctx.close();
});

await test("settings at the minimum window size", async () => {
  const { ctx, page } = await session("project", { width: 760, height: 480 });
  await page.getByRole("navigation", { name: "Tools" }).getByRole("button", { name: "Settings", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: /^Settings/ }).waitFor();
  await noOverflow(page, "settings@min");
  await page.getByRole("navigation", { name: "Settings sections" }).getByRole("button", { name: "Request limits", exact: true }).click();
  await noOverflow(page, "settings limits@min");
  await shot(page, "21-settings-minimum-window");
  await ctx.close();
});

// SCOPE_PHASE=before keeps the screenshots of the layout being replaced; default is "after".
const phase = process.env.SCOPE_PHASE === "before" ? "before" : "after";

/** Anything that scrolls or clips inside the page would hide security-relevant text. */
async function noClippedText(page, label) {
  const bad = await page.evaluate(() => {
    const out = [];
    for (const el of document.querySelectorAll(".main-pane *")) {
      const cs = getComputedStyle(el);
      if (["hidden", "auto", "scroll", "clip"].includes(cs.overflowX) && el.scrollWidth > el.clientWidth + 1 && el.clientWidth > 0) {
        out.push(el.className || el.tagName);
      }
      if (cs.textOverflow === "ellipsis" && el.scrollWidth > el.clientWidth + 1) out.push("ellipsis:" + el.className);
    }
    return out;
  });
  assert.deepEqual(bad, [], `${label}: clipped or scrolling content`);
}

await test(`scope (${phase}): empty, populated and long values at two sizes`, async () => {
  const sizes = [[{ width: 1280, height: 800 }, "wide"], [{ width: 760, height: 480 }, "min"]];
  for (const [vp, tag] of sizes) {
    for (const [scenario, kind] of [["scoperich", "rules"], ["empty-with-project", "empty"]]) {
      const { ctx, page, errors } = await session(scenario === "empty-with-project" ? "project" : scenario, vp);
      if (kind === "empty") {
        await page.getByRole("button", { name: "Target", exact: true }).click();
        await page.getByRole("button", { name: "Remove" }).first().click();
        await page.getByRole("button", { name: "Confirm remove" }).click();
      } else {
        await page.getByRole("button", { name: "Target", exact: true }).click();
      }
      await page.getByRole("heading", { level: 1, name: /^Scope/ }).waitFor();
      await page.waitForTimeout(80);
      await noOverflow(page, `scope ${kind} ${tag}`);
      await allNamed(page, `scope ${kind} ${tag}`);
      if (phase === "after") await noClippedText(page, `scope ${kind} ${tag}`);
      await shot(page, `22-scope-${phase}-${kind}-${tag}`);
      assert.deepEqual(errors, [], errors.join(" | "));
      await ctx.close();
    }
  }
});

await test("scope: keyboard removal flow and visible focus", async () => {
  const { ctx, page } = await session("scoperich");
  await page.getByRole("button", { name: "Target", exact: true }).click();
  const remove = page.getByRole("button", { name: "Remove" }).first();
  await remove.focus();
  // Keyboard modality: :focus-visible does not match script focus after a mouse click.
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Tab");
  assert.ok(await remove.evaluate((el) => el === document.activeElement), "Remove is focused");
  const ring = await remove.evaluate((el) => { const c = getComputedStyle(el); return [c.outlineStyle, parseFloat(c.outlineWidth)]; });
  assert.ok(ring[0] !== "none" && ring[1] >= 2, "Remove shows a focus ring");
  await page.keyboard.press("Enter");
  await page.getByRole("button", { name: "Confirm remove" }).waitFor();
  await page.getByRole("button", { name: "Cancel" }).click();
  assert.equal(await page.getByRole("button", { name: "Remove" }).count(), 5, "cancel removed nothing");
  assert.equal(await page.getByRole("heading", { level: 2 }).count(), 3, "Rules, Add rule, Check a URL");
  await ctx.close();
});

await test("keyboard: palette opens and navigates", async () => {
  const { ctx, page } = await session("project");
  await page.keyboard.press("Control+k");
  await page.getByRole("dialog", { name: "Go to" }).waitFor();
  await page.keyboard.type("targ");
  await shot(page, "15-command-palette");
  await page.keyboard.press("Enter");
  await page.getByRole("heading", { level: 1, name: /^Scope/ }).waitFor();
  await ctx.close();
});

await test("Kiro: closed until Ctrl+L or the button, closes with Esc, no layout overflow", async () => {
  const { ctx, page, errors } = await session("project");
  const panel = page.getByRole("complementary", { name: "Kiro" });
  assert.equal(await panel.count(), 0, "panel starts closed");
  await page.keyboard.press("Control+l");
  await panel.waitFor();
  await page.getByText("Add a model").waitFor();
  await noOverflow(page, "kiro open");
  await allNamed(page, "kiro open");
  await shot(page, "16-kiro-panel");
  await page.getByLabel("Message Kiro").press("Escape");
  await panel.waitFor({ state: "detached" });
  await page.getByRole("button", { name: /^Kiro/ }).click();
  await panel.waitFor();
  await page.getByRole("button", { name: "Models and access" }).click();
  await page.getByRole("switch", { name: "Allow cloud models" }).waitFor();
  await shot(page, "17-kiro-options");
  assert.deepEqual(errors, [], errors.join(" | "));
  await ctx.close();
});

await test("minimum window size (760x480) has no overflow", async () => {
  const { ctx, page } = await session("project", { width: 760, height: 480 });
  await noOverflow(page, "dashboard@min");
  await page.getByRole("navigation", { name: "Tools" }).getByRole("button", { name: "Target", exact: true }).click();
  await noOverflow(page, "scope@min");
  await shot(page, "18-scope-minimum-window");
  await ctx.close();
});

await test("only known commands were called and nothing left localhost", async () => {
  const { ctx, page } = await session("project");
  for (const n of ["Target", "Proxy", "Repeater", "Access", "Decoder", "Comparer", "Logger", "Settings", "Projects", "Agents"]) {
    await page.getByRole("navigation", { name: "Tools" }).getByRole("button", { name: n, exact: true }).click();
  }
  await page.keyboard.press("Control+l");
  await page.getByRole("complementary", { name: "Kiro" }).waitFor();
  const calls = await page.evaluate(() => window.__calls);
  for (const c of calls) assert.ok(KNOWN_COMMANDS.has(c), `unexpected command ${c}`);
  assert.deepEqual(outbound, [], "outbound requests");
  await ctx.close();
});

await browser.close();
closeServer();
if (failures.length > 0) {
  console.log(`\n${failures.length} failed`);
  process.exit(1);
}
console.log("\nall UI checks passed");
