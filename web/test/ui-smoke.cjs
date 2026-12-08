const assert = require("node:assert/strict");
const { chromium } = require("playwright");

async function main() {
  const origin = process.env.ANTON_DASHBOARD_ORIGIN;
  assert(origin && process.env.ANTON_SMOKE_USER && process.env.ANTON_SMOKE_PASSWORD);
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.ANTON_BROWSER_EXECUTABLE || undefined,
  });
  try {
    const page = await browser.newPage({
      // The shell smoke check verifies TLS separately with its temporary CA.
      ignoreHTTPSErrors: true,
      httpCredentials: {
        origin,
        username: process.env.ANTON_SMOKE_USER,
        password: process.env.ANTON_SMOKE_PASSWORD,
      },
    });
    const pageErrors = [];
    page.on("pageerror", (error) => pageErrors.push(error.message));
    assert((await page.goto(origin)).ok());
    await page.getByText("Diagnostic only", { exact: false }).waitFor();
    await page.getByRole("textbox", { name: /file path/i }).fill("diagnostic.txt");
    await page.getByRole("button", { name: "Scan file" }).click();
    await page.getByText("File scan · match · complete", { exact: true }).waitFor();
    await page.getByRole("region", { name: "Recent findings" }).getByText("diagnostic.txt").first().waitFor();
    await page.getByRole("button", { name: "Scan directory" }).click();
    await page.getByText("Directory scan · partial", { exact: true }).waitFor();

    // Hold the job in each UI state to verify the cancellation flow deterministically.
    const id = "ab".repeat(16);
    let cancelled = false;
    await page.route("**/api/scan/full", (route) => route.fulfill({ status: 202, json: { job_id: id } }));
    await page.route(`**/api/scan/jobs/${id}`, (route) => {
      if (route.request().method() === "DELETE") {
        cancelled = true;
        return route.fulfill({ json: { job_id: id } });
      }
      return route.fulfill({
        json: {
          job_id: id,
          progress: { files: 1, matches: 0, incomplete: 0, excluded: 0, state: cancelled ? "cancelled" : "running" },
        },
      });
    });
    await page.getByRole("button", { name: "Scan directory" }).click();
    await page.getByRole("button", { name: "Cancel scan" }).click();
    await page.getByText("Directory scan · cancelled", { exact: true }).waitFor();
    await page.setViewportSize({ width: 375, height: 812 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(pageErrors, []);
    console.log("Anton dashboard browser checks passed.");
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
