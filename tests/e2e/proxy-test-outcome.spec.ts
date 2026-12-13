import { expect, test, type Page } from "@playwright/test";

// The Test button of a proxy row has to say when the test itself could not run.
async function openProxies(page: Page, scenario: string) {
  await page.goto(`/?e2e=${scenario}`, { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Proxies" }).click();
  await expect(page.getByText("US Sanitize 1")).toBeVisible();
}

const row = (page: Page) => page.locator(".p-cols").filter({ hasText: "US Sanitize 1" });
const testButton = (page: Page) => row(page).getByRole("button", { name: "Test TCP + UDP + geo" });

test("a test that cannot run shows its error and leaves the row untested", async ({ page }) => {
  await openProxies(page, "proxy-test-error");
  await testButton(page).click();
  await expect(page.locator(".toast-err").last()).toContainText("fixture proxy test failed");
  await expect(row(page)).toContainText("not tested");
  // The button is usable again, not stuck in the testing state.
  await expect(testButton(page)).toBeEnabled();
});

test("a test that runs shows its result and no error", async ({ page }) => {
  await openProxies(page, "default");
  await testButton(page).click();
  await expect(row(page)).toContainText("Active");
  await expect(page.locator(".toast-err")).toHaveCount(0);
});
