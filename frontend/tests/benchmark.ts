// Run with Node 24 against a freshly started, loopback-only demo.
// The measured window is navigation start to the second frame after visible
// data. Browser launch, warm-up and Playwright's polling time are excluded.
import { chromium } from "@playwright/test";
const base = new URL(process.env.BASE_URL ?? "http://127.0.0.1:8090");
if (
  !["localhost", "127.0.0.1", "[::1]"].includes(base.hostname) ||
  !(await (await fetch(new URL("/api/session", base))).json()).demo
)
  throw new Error("An isolated local demo is required");
const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM_PATH,
});
const started = Date.now();
try {
  const page = await browser.newPage({
    viewport: { width: 1440, height: 960 },
  });
  for (const route of ["overview", "topology"]) {
    const ms = [];
    for (let i = 0; i <= 20; i++) {
      await page.goto(new URL("/?sample=" + i + "#" + route, base).href, {
        waitUntil: "commit",
      });
      const duration = await page.evaluate(async (screen) => {
        const selectors =
          screen === "overview"
            ? [
                ".metrics",
                ".plot svg",
                ".mini-map",
                ".detection-table tbody tr",
                ".status.online",
              ]
            : [".network-node", ".react-flow__edge-path", ".map-footer"];
        const start = performance.now();
        while (
          !selectors.every(
            (s) => document.querySelector(s)?.getBoundingClientRect().width,
          )
        ) {
          if (performance.now() - start > 20000)
            throw new Error("Missing UI data");
          await new Promise(requestAnimationFrame);
        }
        await document.fonts.ready;
        await new Promise(requestAnimationFrame);
        await new Promise(requestAnimationFrame);
        return Math.round(performance.now());
      }, route);
      if (i) ms.push(duration);
    }
    const ordered = [...ms].sort((a, b) => a - b);
    const p = (percentile: number) =>
      ordered[Math.ceil(percentile * ordered.length) - 1];
    console.log(
      JSON.stringify({
        browser: browser.version(),
        route,
        p50: p(0.5),
        p95: p(0.95),
        p99: p(0.99),
        ms,
        elapsedMs: Date.now() - started,
      }),
    );
  }
} finally {
  await browser.close();
}
