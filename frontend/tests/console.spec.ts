import { test, expect } from "@playwright/test";
test.beforeEach(async ({ request, page }) => {
  const resp = await request.get("/api/session");
  expect(await resp.json()).toMatchObject({ demo: true, role: "admin" });
  page.on("pageerror", (err) => {
    throw err;
  });
});
test("overview and evidence navigation", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Simulated telemetry")).toBeVisible();
  await expect(page.getByText("Connected", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("img", { name: /Connection and process/ }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Event explorer" }).click();
  await page.getByLabel("Event type").selectOption("connect");
  await page.getByLabel("Host", { exact: true }).selectOption("edge-01");
  await page.getByRole("searchbox").fill("nginx");
  await expect(page.locator("tbody tr").first()).toContainText("nginx");
  await page.getByRole("button", { name: "Pause" }).click();
  await page.getByRole("button", { name: "Show UTC" }).click();
  await expect(page.locator("tbody tr").first()).toContainText("UTC");
  await page.locator("tbody button").first().click();
  const sheet = page.getByRole("dialog");
  await expect(sheet).toContainText("Destination");
  await expect(sheet).toContainText("edge-01");
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Resume" }).click();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page.locator(".pager")).toContainText("31–60");
  await page.getByRole("searchbox").fill("no-such-process");
  await expect(page.getByText("No records match these filters")).toBeVisible();
  await page.getByRole("link", { name: "Processes", exact: true }).click();
  await page.getByRole("button", { name: "Process tree" }).click();
  await page
    .getByRole("button", { name: "worker", exact: true })
    .first()
    .click();
  await expect(sheet.locator(".activity")).toContainText("worker");
  await page.keyboard.press("Escape");
  await page.getByRole("link", { name: "Agents", exact: true }).click();
  await page.getByRole("button", { name: "api-01" }).click();
  await expect(sheet).toContainText("Capabilities");
  await expect(sheet).toContainText("connect");
});
test("topology groups observed paths with selectable nodes, links and filters", async ({
  page,
}) => {
  await page.goto("/#topology");
  await expect(page.locator(".network-node b").first()).toHaveCSS(
    "color",
    "rgb(231, 237, 245)",
  );
  await page.locator(".react-flow__node").filter({ hasText: "nginx" }).click();
  const sheet = page.getByRole("dialog");
  await expect(sheet).toContainText("nginx");
  await sheet.getByLabel("Observation").selectOption("1");
  await page.keyboard.press("Escape");
  await page.locator(".react-flow__edge-textbg").first().click();
  await expect(sheet).toContainText("Observed path");
  await expect(sheet).toContainText("closed before established");
  await page.keyboard.press("Escape");
  await page.locator(".react-flow__controls-zoomin").click();
  await page.locator(".react-flow__controls-fitview").click();
  await page.getByRole("searchbox").fill("nginx");
  await expect(
    page.locator(".network-node").filter({ hasText: "worker" }),
  ).toHaveCount(0);
  await expect(
    page.locator(".network-node").filter({ hasText: "nginx" }),
  ).toHaveCount(1);
  await page.getByLabel("Time range").selectOption("900000");
  await expect(page.getByRole("searchbox")).toHaveValue("nginx");
  await expect(
    page.locator(".network-node").filter({ hasText: "nginx" }),
  ).toHaveCount(1);
  await expect(
    page.locator(".network-node").filter({ hasText: "worker" }),
  ).toHaveCount(0);
});
test("review and acknowledge an observation in a fresh demo", async ({
  page,
}) => {
  await page.goto("/#security");
  await page.getByLabel("Status", { exact: true }).selectOption("open");
  await page.getByLabel("Severity", { exact: true }).selectOption("high");
  await expect(page.locator("tbody .severity").first()).toHaveText("high");
  await page.getByLabel("Severity", { exact: true }).selectOption("");
  await page.locator("tbody button").first().click();
  const sheet = page.getByRole("dialog");
  await expect(sheet).toContainText("Investigation timeline");
  await expect(sheet.locator(".activity")).toBeVisible();
  const response = page.waitForResponse((r) => r.url().endsWith("/ack"));
  await sheet.getByRole("button", { name: "Acknowledge" }).click();
  expect((await response).ok()).toBe(true);
  await expect(sheet).toHaveCount(0);
  await expect(page.locator(".note[role=status]")).toContainText(
    "Acknowledged: ",
  );
  await page.getByLabel("Status", { exact: true }).selectOption("acknowledged");
  await expect(page.locator("tbody tr").first()).toContainText("Acknowledged");
});
test("a detection shows whether its connection was established", async ({
  page,
}) => {
  await page.goto("/#security");
  const rows = page.locator("tbody tr").filter({ hasText: "203.0.113.42:443" });
  await expect(rows).toHaveCount(2);
  const sheet = page.getByRole("dialog");
  const outcome = sheet.locator("dl > div").filter({ hasText: "Outcome" });
  // Newest first: the later attempt succeeded and the earlier one did not.
  for (const [index, text] of [
    "Established",
    "Closed before established",
  ].entries()) {
    await rows.nth(index).getByRole("button").click();
    await expect(outcome.locator("dd")).toHaveText(text);
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
  }
  await page.getByRole("link", { name: "Event explorer" }).click();
  await page.getByLabel("Event type").selectOption("outcome");
  await expect(page.locator("tbody tr").first()).toContainText(/established/i);
  await expect(page.locator("tbody .type").first()).toHaveText("outcome");
});
test("rule validation, versioning and disabling", async ({ page }) => {
  const name = "Test policy " + Date.now();
  await page.goto("/#rules");
  await page.getByRole("button", { name: "New rule" }).click();
  const sheet = page.getByRole("dialog");
  await sheet.getByLabel("Rule ID").fill(name.replaceAll(" ", "-"));
  await sheet.getByLabel("Name", { exact: true }).fill(name);
  await sheet.getByLabel("Destination IP").fill("invalid");
  for (const field of [
    "Description",
    "Rationale",
    "Known false positives",
    "Recommended investigation",
  ])
    await sheet.getByLabel(field).fill("Local demo observation");
  await sheet.getByLabel("Destination IP").press("Enter");
  await expect(sheet.getByRole("alert")).toContainText(
    "single IPv4 or IPv6 address",
  );
  await expect(sheet.getByRole("alert")).toBeInViewport();
  await sheet.getByLabel("Destination IP").fill("192.0.2.99");
  await sheet.getByLabel("Rationale").fill("First line\nSecond line");
  await sheet.getByRole("button", { name: "Save rule" }).click();
  const row = page.locator("tbody tr").filter({ hasText: name });
  await expect(row).toContainText("v1");
  await row.getByRole("button").click();
  await sheet.getByLabel("Enabled").uncheck();
  await sheet.getByRole("button", { name: "Save rule" }).click();
  await expect(row).toContainText("v2");
  await expect(row).toContainText("Disabled");
});
test("rule edits are not lost by accident", async ({ page }) => {
  await page.goto("/#rules");
  const opener = page.getByRole("button", { name: "Connection burst" });
  const sheet = page.getByRole("dialog");
  await opener.click();
  await page.keyboard.press("Escape");
  await expect(sheet).toHaveCount(0);
  await expect(opener).toBeFocused();
  await opener.click();
  const name = sheet.getByLabel("Name", { exact: true });
  await name.fill("Edited");
  // Releasing a text selection on the backdrop is not a click on it.
  const box = (await name.boundingBox())!;
  await page.mouse.move(box.x + 60, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(100, box.y);
  await page.mouse.up();
  await expect(name).toHaveValue("Edited");
  await expect(sheet.getByRole("alert")).toHaveCount(0);
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press("Escape");
    await expect(sheet.getByRole("alert")).toContainText("unsaved changes");
  }
  await sheet.getByRole("button", { name: "Keep editing" }).click();
  await expect(name).toHaveValue("Edited");
  await page.mouse.click(100, 400);
  await sheet.getByRole("button", { name: "Discard" }).click();
  await expect(sheet).toHaveCount(0);
  await expect(opener).toBeVisible();
});
test("a burst detection marks its trigger among earlier events", async ({
  page,
}) => {
  await page.goto("/#security");
  await page.getByRole("button", { name: "Connection burst" }).first().click();
  const sheet = page.getByRole("dialog");
  const trigger = sheet.locator(".activity .trigger");
  await expect(trigger).toHaveCount(1);
  const fact = sheet
    .locator("dl > div")
    .filter({ hasText: "Detected" })
    .first();
  await expect(trigger.locator("time")).toHaveText(
    await fact.locator("dd").innerText(),
  );
  await expect(sheet.locator(".activity > div").first()).not.toHaveClass(
    "trigger",
  );
});
test("the topology opens from the keyboard", async ({ page }) => {
  await page.goto("/#topology");
  const sheet = page.getByRole("dialog");
  for (const [item, key] of [
    [page.locator(".react-flow__node").first(), "Enter"],
    [page.locator(".react-flow__node").first(), "Space"],
    [page.locator(".react-flow__edge").first(), "Enter"],
  ] as const) {
    await item.focus();
    await page.keyboard.press(key);
    await expect(sheet).toContainText("Connection inspector");
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
    await expect(item).toBeFocused();
  }
});
test("overview counts lead to the records behind them", async ({ page }) => {
  const total = async (path: string) =>
    (await (await page.request.get("/api/" + path)).json()).total as number;
  await page.goto("/");
  await page.getByRole("link", { name: /not established/ }).click();
  await expect(page.getByLabel("Outcome")).toHaveValue("closed");
  await expect(page.locator("tbody tr").first()).toContainText(
    "Closed before established",
  );
  await expect(page.locator(".pager")).toContainText(
    "of " + (await total("events?outcome=closed")),
  );
  await page.getByLabel("Event type").selectOption("exec");
  await expect(page.getByLabel("Outcome")).toHaveValue("");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByLabel("Event type")).toHaveValue("");
  await expect(page.getByRole("button", { name: "Clear filters" })).toHaveCount(
    0,
  );
  await page.getByRole("link", { name: "Overview" }).click();
  const open = await total("detections?status=open");
  await page.getByRole("link", { name: open + " open", exact: true }).click();
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue("open");
  await expect(page.locator("tbody tr")).toHaveCount(open);
});
test("detections can be searched and filtered by host", async ({ page }) => {
  await page.goto("/#security");
  const rows = page.locator("tbody tr");
  await page.getByRole("searchbox").fill("203.0.113.42:443");
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("Restricted destination");
  await page.getByLabel("Host", { exact: true }).selectOption("db-01");
  await expect(page.getByText("No records match these filters")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("searchbox")).toHaveValue("");
  await expect(rows).toHaveCount(9);
});
test("filters survive a new time range and the page starts over", async ({
  page,
}) => {
  await page.goto("/#events");
  await page.getByLabel("Event type").selectOption("connect");
  await page.getByRole("searchbox").fill("203.0.113.42:443");
  await expect(page.locator("tbody tr").first()).toContainText(
    "203.0.113.42:443",
  );
  await page.getByRole("searchbox").fill("");
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page.locator(".pager")).toContainText("31–60");
  await page.getByRole("button", { name: "Pause" }).click();
  await page.getByLabel("Time range").selectOption("21600000");
  await expect(page.getByRole("button", { name: "Pause" })).toBeEnabled();
  await expect(page.locator(".pager")).toContainText("1–30");
  await expect(page.getByLabel("Event type")).toHaveValue("connect");
});
test("the overview map stays inside its panel", async ({ page }) => {
  for (const [width, height] of [
    [1920, 1080],
    [1440, 900],
    [768, 1024],
    [390, 844],
  ]) {
    await page.setViewportSize({ width, height });
    await page.goto("/");
    const map = (await page.locator(".mini-map").boundingBox())!;
    for (const label of await page.locator(".mini-map span").all()) {
      const box = (await label.boundingBox())!;
      expect(box.y).toBeGreaterThanOrEqual(map.y);
      expect(box.y + box.height).toBeLessThanOrEqual(map.y + map.height);
    }
  }
});
test("small screens keep navigation and filters accessible", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(page.getByText("Simulated demo")).toBeVisible();
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("link", { name: "Event explorer" }).click();
  await expect(page.locator("tbody tr").first()).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.goto("/#topology");
  await page.getByLabel("Inspect path").selectOption("0");
  await expect(page.getByRole("dialog")).toContainText("Observed path");
  await page.keyboard.press("Escape");
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
});
test("anonymous, invalid login and read-only states", async ({ page }) => {
  await page.route("**/api/session", (r) =>
    r.request().method() === "POST"
      ? r.fulfill({ status: 401, json: { error: "invalid token" } })
      : r.fulfill({ json: { demo: false, role: "anonymous" } }),
  );
  await page.goto("/");
  await page.getByLabel("Access token").fill("invalid");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText("Invalid token");
  await expect(page.getByLabel("Access token")).toHaveValue("");
  await page.route("**/api/session", (r) =>
    r.fulfill({ json: { demo: false, role: "viewer" } }),
  );
  await page.goto("/#rules");
  await page.reload();
  await expect(page.locator("tbody tr").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "New rule" })).toHaveCount(0);
  await page.locator("tbody button").first().click();
  await expect(page.getByLabel("Enabled")).toBeDisabled();
});
test("recovers after API and stream failures, renders telemetry as text", async ({
  page,
}) => {
  await page.route("**/api/stream", (r) => r.fulfill({ status: 503 }), {
    times: 1,
  });
  await page.route("**/api/events?*", (r) =>
    r.fulfill({ status: 503, json: { error: "storage unavailable" } }),
  );
  await page.goto("/#events");
  await expect(page.getByText("Reconnecting")).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("Storage unavailable");
  await page.unroute("**/api/events?*");
  const value = "<b>untrusted</b>";
  await page.route("**/api/events?*", async (r) => {
    const response = await r.fetch();
    const json = await response.json();
    json.items[0].process = value;
    await r.fulfill({ response, json });
  });
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("button", { name: value })).toBeVisible();
  await expect(page.locator("tbody b")).toHaveCount(0);
  await expect(page.getByText("Connected", { exact: true })).toBeVisible();
});

test("pause waits for search and container filters to settle", async ({
  page,
}) => {
  const now = Date.now();
  await page.clock.install({ time: new Date(now - 60000) });
  await page.goto("/#events");
  const pause = page.getByRole("button", { name: "Pause" });
  await expect(pause).toBeEnabled();
  await page.clock.pauseAt(new Date(now));
  await page.getByRole("searchbox").fill("nginx");
  await expect(pause).toBeDisabled();
  await page.clock.resume();
  await expect(pause).toBeEnabled();
  await page.clock.pauseAt(new Date(now + 60000));
  await page.getByLabel("Container", { exact: true }).fill("ingress");
  await expect(pause).toBeDisabled();
  await page.clock.resume();
  await pause.click();
  await expect(page.getByRole("button", { name: "Resume" })).toBeVisible();
  await expect(page.locator("tbody tr").first()).toContainText("nginx");
  await expect(page.locator("tbody tr").first()).toContainText("ingress");
});
