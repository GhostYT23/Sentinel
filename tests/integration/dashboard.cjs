// Exercise the real HTTPS login, restricted endpoint evidence and persisted ack.
// Only the ephemeral lab server's public key receives a browser trust exception.
const { readFileSync } = require("node:fs");
const { createHash, X509Certificate } = require("node:crypto");
const { createRequire } = require("node:module");
const { resolve } = require("node:path");
const { chromium, expect } = createRequire(resolve("frontend/package.json"))(
  "@playwright/test",
);
const [, , root, status, mode] = process.argv;
const kernel = mode === "kernel";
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
    await page
      .getByLabel("Access token")
      .fill(readFileSync(root + "/" + role + ".token", "utf8").trim());
    await page.getByRole("button", { name: "Sign in" }).click();
    const row = page
      .getByRole("row")
      .filter({ hasText: "Restricted destination" });
    for (const text of [
      kernel ? "wget" : "sentinel-test",
      "lab.local",
      kernel ? "203.0.113.42:18765" : "203.0.113.42:9876",
      status,
    ])
      await expect(row).toContainText(text, { ignoreCase: true });
    await row.click();
    const dialog = page.getByRole("dialog");
    if (kernel) {
      const [agent] = await page.evaluate(
        async () => (await (await fetch("/api/agents")).json()).items,
      );
      expect(agent).toMatchObject({ agent: "node-1", dropped: 0, queued: 0 });
      expect(agent.observed).toBeGreaterThanOrEqual(3);
      expect(agent.transmitted).toBe(agent.observed);
      const events = await page.evaluate(async () => {
        const response = await fetch("/api/events?process=wget&host=lab.local");
        return (await response.json()).items;
      });
      const exec = events.find((e) => e.type === "exec");
      expect(exec).toMatchObject({ agent: "node-1", ppid: 1 });
      expect(events).toHaveLength(4);
      for (const event of events) expect(event.ppid).toBe(1);
      expect(events).toContainEqual(
        expect.objectContaining({
          pid: exec.pid,
          type: "connect",
          dst: "203.0.113.42",
          dport: 18765,
          state: "SYN_SENT",
          protocol: "tcp",
          outcome: "closed",
        }),
      );
      expect(events).toContainEqual(
        expect.objectContaining({
          pid: exec.pid,
          type: "outcome",
          state: "CLOSE",
          attempt: events.find((e) => e.type === "connect").id,
        }),
      );
      expect(events).toContainEqual(
        expect.objectContaining({ pid: exec.pid, type: "exit" }),
      );
      await expect(dialog).toContainText(String(exec.pid));
      console.log(
        "Restored wget exec, TCP attempt, outcome and exit for PID",
        exec.pid,
      );
    } else {
      await expect(dialog).toContainText("40001");
    }
    // Joined again from the journal after every restart.
    await expect(dialog).toContainText("Closed before established");
    await expect(dialog).toContainText("Exec");
    const ack = dialog.getByRole("button", { name: "Acknowledge" });
    if (status === "open") {
      await ack.click();
      await expect(row).toContainText("Acknowledged");
    } else {
      await expect(ack).toHaveCount(0);
    }
    console.log(
      "Restored " + status + " detection and verified " + role + " workflow",
    );
  } finally {
    await browser.close();
  }
}
verify().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
