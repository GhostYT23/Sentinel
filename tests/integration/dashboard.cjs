// Exercise the real HTTPS login, restricted endpoint evidence and persisted ack.
// Only the ephemeral lab server's public key receives a browser trust exception.
const { readFileSync } = require("node:fs");
const { createHash, X509Certificate } = require("node:crypto");
const { createRequire } = require("node:module");
const { resolve } = require("node:path");
const { chromium, expect } = createRequire(resolve("frontend/package.json"))("@playwright/test");
const [, , root, status] = process.argv;
const leaf = new X509Certificate(readFileSync(root + "/server.crt"));
const pin = createHash("sha256")
  .update(leaf.publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");

async function verify() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH || undefined,
    args: ["--ignore-certificate-errors-spki-list=" + pin],
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(30000);
    await page.goto("https://127.0.0.1:18443/#security");
    const role = status === "open" ? "admin" : "viewer";
    await page.getByLabel("Access token").fill(readFileSync(root + "/" + role + ".token", "utf8").trim());
    await page.getByRole("button", { name: "Sign in" }).click();
    const row = page.getByRole("row").filter({ hasText: "Restricted destination" });
    for (const text of ["sentinel-test", "lab.local", "203.0.113.42:9876", status])
      await expect(row).toContainText(text);
    await row.click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("40001");
    await expect(dialog).toContainText("exec");
    const ack = dialog.getByRole("button", { name: "Acknowledge" });
    if (status === "open") {
      await ack.click();
      await expect(row).toContainText("acknowledged");
    } else {
      await expect(ack).toHaveCount(0);
    }
    console.log("Restored " + status + " detection and verified " + role + " workflow");
  } finally {
    await browser.close();
  }
}
verify().catch((err) => { console.error(err); process.exitCode = 1; });
