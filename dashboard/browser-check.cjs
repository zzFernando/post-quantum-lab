const { createRequire } = require("node:module");
const assert = require("node:assert/strict");
const { chromium } = createRequire(process.env.PLAYWRIGHT_PACKAGE)("playwright");

(async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    await page.goto("http://127.0.0.1:8765/");
    await page.locator("#measurements").waitFor();
    assert.match(await page.locator("#rows").innerText(), /Hybrid minus X25519/);
    await page.selectOption("#experiment", "primitives");
    await page.selectOption("#metric", "derive");
    await page.selectOption("#algorithm", "X25519");
    assert.equal(await page.locator("#rows tr").count(), 1);
    await page.selectOption("#experiment", "signatures");
    await page.selectOption("#metric", "sign");
    assert.match(await page.locator("#rows").innerText(), /ML-DSA-65/);
    await page.selectOption("#experiment", "wire");
    assert.match(await page.locator("#rows").innerText(), /1,355/);
    await page.selectOption("#experiment", "network");
    const campaignPublished = await page.locator("#metric").isEnabled();
    if (!campaignPublished) {
      assert.match(await page.locator("#context").innerText(), /unavailable/);
      assert.equal(await page.locator("#measurements").isVisible(), false);
    } else {
      assert.match(await page.locator("#filter-label").innerText(), /Network profile/);
    }
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
