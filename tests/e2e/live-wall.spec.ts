import { expect, test, type Page } from "@playwright/test";

const PIXEL = "data:image/svg+xml;base64," + Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="5"/>').toString("base64");

async function open(page: Page) {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Beta Research")).toBeVisible();
}
const html = (page: Page, name: string) => page.locator("html").getAttribute(`data-e2e-${name}`);

test.use({ userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" });

test("the live view shows running profiles only, opens a window and keeps up with it", async ({ page }) => {
  await page.clock.install();
  await open(page);
  await page.getByRole("tab", { name: "Live" }).click();
  const tile = page.locator('[data-live="profile-beta"]');
  await expect(tile.getByText("Beta Research")).toBeVisible();
  await expect(tile.locator("img")).toBeVisible();
  await expect(page.locator("[data-live]")).toHaveCount(1); // the idle profile has no tile

  await tile.getByRole("button", { name: "Show the window of Beta Research" }).click();
  expect(await html(page, "shown-window")).toBe("profile-beta");

  // A new picture replaces the old one; a minimised window keeps the last one, marked.
  const set = (view: object) => page.evaluate((v) => {
    (window as unknown as { __e2eLiveViews: object }).__e2eLiveViews = { "profile-beta": v };
  }, view);
  await set({ state: "picture", stamp: "2", url: PIXEL });
  await page.clock.runFor(2_100);
  await expect(tile.locator("img")).toHaveAttribute("src", PIXEL);
  await set({ state: "minimized" });
  await page.clock.runFor(2_100);
  await expect(tile.getByText("Minimized")).toBeVisible();
  await expect(tile.locator("img")).toHaveAttribute("src", PIXEL);

  // Back on the list nothing is drawn any more.
  await page.getByRole("tab", { name: "List" }).click();
  const calls = await html(page, "live-views");
  await page.clock.runFor(6_000);
  expect(await html(page, "live-views")).toBe(calls);
});

test("the live view says so when the search hides every running profile", async ({ page }) => {
  await open(page);
  await page.getByRole("tab", { name: "Live" }).click();
  await page.getByPlaceholder("Search").fill("VN Automation");
  await expect(page.getByText("1 running, hidden by the folder, search or filters.")).toBeVisible();
  await page.getByRole("button", { name: "Show the list" }).click();
  await expect(page.getByText("VN Automation 001 - No Proxy")).toBeVisible();
});

test.describe("on Linux", () => {
  test.use({ userAgent: "Mozilla/5.0 (X11; Linux x86_64)" });
  test("there is no live view", async ({ page }) => {
    await open(page);
    await expect(page.getByRole("tab", { name: "Live" })).toHaveCount(0);
  });
});
