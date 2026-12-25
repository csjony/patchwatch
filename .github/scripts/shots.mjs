// Screenshots of the demo dashboard, checked as they're taken.
import { chromium } from "playwright";

const [url, out] = process.argv.slice(2);
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
await page.goto(url);
await page.locator("#rows tr.row").first().waitFor();
const shot = (name, opts = {}) => page.screenshot({ path: `${out}/${name}.png`, ...opts });

await shot("dashboard");
const rows = await page.locator("#rows tr.row").count();
if (rows < 3) throw new Error(`expected open findings, got ${rows}`);

await page.locator("#findings").scrollIntoViewIfNeeded();
await page.locator("#rows tr.row", { hasText: "SQL query built from strings" }).click();
await page.locator("#detail h2", { hasText: "SQL" }).waitFor();
await shot("finding", { clip: await page.locator("#findings").boundingBox() });

await page.locator("#rows tr.row", { hasText: "TLS verification" }).click();
await page.locator("#detail .timeline li.reopened").waitFor();
await shot("reopened", { clip: await page.locator("#findings").boundingBox() });

await page.locator('[data-tab="accepted"]').click();
await page.locator("#rows tr.row").first().click();
await page.locator("#detail .timeline li.accepted").waitFor();
await shot("accepted", { clip: await page.locator("#findings").boundingBox() });

await page.locator('[data-tab="fixed"]').click();
const fixed = await page.locator("#rows tr.row").count();
if (fixed < 20) throw new Error(`expected the developer's fixes, got ${fixed}`);
await shot("fixed", { clip: await page.locator("#findings").boundingBox() });

await page.locator("#scans").scrollIntoViewIfNeeded();
await shot("scans", { clip: await page.locator("#scans").boundingBox() });
await page.locator("#gate").scrollIntoViewIfNeeded();
await shot("gate", { clip: await page.locator("#gate").boundingBox() });

if (errors.length) throw new Error("page errors: " + errors.join("; "));
await browser.close();
console.log(`screenshots written: ${rows} open, ${fixed} fixed`);
