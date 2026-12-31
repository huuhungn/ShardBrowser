import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto("/?e2e=many-profiles");
  await expect(page.getByText("1000 profiles")).toBeVisible();
});

test("a ticked page offers the rows of every other page", async ({ page }) => {
  await page.getByLabel("Select all profiles on this page").check({ force: true });
  await expect(page.getByText("20 selected")).toBeVisible();
  await page.getByRole("button", { name: "Select all 1000" }).click();
  await expect(page.getByText("1000 selected")).toBeVisible();
  await expect(page.getByRole("button", { name: "Select all 1000" })).toHaveCount(0);
});

test("the offer covers what the search matches, not the whole library", async ({ page }) => {
  await page.getByPlaceholder("Search...").fill("Store 77");
  await expect(page.locator(".name-main")).toHaveCount(11);
  await page.getByLabel("Select all profiles on this page").check({ force: true });
  await expect(page.getByText("11 selected")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Select all \d/ })).toHaveCount(0);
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
