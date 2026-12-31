import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto("/?e2e=many-profiles");
  await expect(page.getByText("1000 profiles")).toBeVisible();
});

test("a ticked page offers the rows of every other page", async ({ page }) => {
  const row = page.getByText("Store 5", { exact: true });
  const before = await row.boundingBox();
  const selectAll = page.getByLabel("Select all profiles on this page");
  await selectAll.check({ force: true });
  await expect(page.getByText("20 selected")).toBeVisible();
  // The offer must not push a row under the cursor.
  expect(await row.boundingBox()).toEqual(before);
  await page.getByRole("button", { name: "Select all 1000" }).click();
  await expect(page.getByText("1000 selected")).toBeVisible();
  await expect(page.getByRole("button", { name: "Select all 1000" })).toHaveCount(0);
  await expect(selectAll).toBeFocused();
});

test("the offer covers what the search matches, not the whole library", async ({ page }) => {
  await page.getByPlaceholder("Search...").fill("Store 7");
  await expect(page.getByText("111 profiles")).toBeVisible();
  await page.getByLabel("Select all profiles on this page").check({ force: true });
  await page.getByRole("button", { name: "Select all 111" }).click();
  await expect(page.getByText("111 selected")).toBeVisible();
});

test("launching more than a page of profiles asks first", async ({ page }) => {
  await page.getByLabel("Select all profiles on this page").check({ force: true });
  await page.getByRole("button", { name: "Select all 1000" }).click();
  await page.getByText("1000 selected").locator("..").getByRole("button", { name: "Launch" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Launch 1000 browsers?");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByText("1000 selected")).toBeVisible();
});

test("clearing the selection calls off the launches still to come", async ({ page }) => {
  await page.getByLabel("Select all profiles on this page").check({ force: true });
  await page.getByRole("button", { name: "Select all 1000" }).click();
  const bar = page.getByText("1000 selected").locator("..");
  await bar.getByRole("button", { name: "Launch" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "OK" }).click();
  const launches = () => page.evaluate(() => Number(document.documentElement.dataset.e2eLaunches ?? 0));
  await expect.poll(launches).toBeGreaterThan(0);
  await bar.getByRole("button", { name: "Clear" }).click();
  const atClear = await launches();
  await page.waitForTimeout(600);
  expect(await launches()).toBeLessThanOrEqual(atClear + 1);
});
