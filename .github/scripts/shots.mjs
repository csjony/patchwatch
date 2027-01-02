// Screenshots of the demo dashboard, checked as they're taken, and an accessibility check of every view.
import { chromium } from "playwright";
import { createRequire } from "node:module";

const axePath = createRequire(import.meta.url).resolve("axe-core/axe.min.js");
const [url, out] = process.argv.slice(2);
const base = url.replace(/\/$/, "");
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
const shot = (p, name) => p.screenshot({ path: `${out}/${name}.png` });
const go = async (p, hash) => { await p.goto(`${base}/${hash}`); await p.waitForTimeout(300); };

await go(page, "#/findings");
await page.locator(".row-btn").first().waitFor();
const rows = await page.locator(".row-btn").count();
if (rows < 3) throw new Error(`expected open findings, got ${rows}`);
await shot(page, "dashboard");

await page.locator(".row-btn", { hasText: "SQL query built from strings" }).click();
await page.locator("#detail h2", { hasText: "SQL" }).waitFor();
await shot(page, "finding");

await page.locator(".row-btn", { hasText: "TLS verification" }).click();
await page.locator("#detail .timeline li.reopened").waitFor();
await shot(page, "reopened");

await page.locator('[data-f="status"][data-v="accepted"]').click();
await page.locator(".row-btn").first().click();
await page.locator("#detail .timeline li.accepted").waitFor();
await shot(page, "accepted");

await page.locator('[data-f="status"][data-v="fixed"]').click();
const fixed = await page.locator(".row-btn").count();
if (fixed < 20) throw new Error(`expected the developer's fixes, got ${fixed}`);
await shot(page, "fixed");

await go(page, "#/scans");
await page.locator(".commit").first().waitFor();
await shot(page, "scans");
await go(page, "#/gate");
await page.getByText("patchwatch / security").waitFor();
await shot(page, "gate");
await go(page, "#/how");
await shot(page, "how");

const phone = await browser.newPage({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 });
phone.on("pageerror", (e) => errors.push(e.message));
await go(phone, "#/findings");
await phone.locator(".row-btn").first().waitFor();
await shot(phone, "phone");
await phone.locator(".row-btn", { hasText: "SQL query built from strings" }).click();
await phone.locator("#detail h2", { hasText: "SQL" }).waitFor();
await shot(phone, "phone-finding");

// Accessibility: every view at desktop and phone width, with no serious or critical axe findings.
const sqlId = new URL(phone.url()).hash.split("/")[2];
for (const p of [page, phone]) {
  for (const hash of ["#/findings", `#/finding/${sqlId}`, "#/scans", "#/gate", "#/how"]) {
    await go(p, hash);
    const wide = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (wide > 0) errors.push(`${hash} is ${wide}px too wide at ${p.viewportSize().width}px`);
    await p.addScriptTag({ path: axePath });
    const found = await p.evaluate(async () => (await window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "best-practice"] }))
      .violations.filter((v) => ["serious", "critical"].includes(v.impact)).map((v) => `${v.id} (${v.nodes.length})`));
    if (found.length) errors.push(`axe on ${hash} at ${p.viewportSize().width}px: ${found.join("; ")}`);
  }
}

if (errors.length) throw new Error("page errors: " + errors.join("; "));
await browser.close();
console.log(`screenshots written: ${rows} open, ${fixed} fixed; axe clean on every view`);
