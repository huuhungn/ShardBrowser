import { expect, test, type Page } from "@playwright/test";

async function choose(page: Page, query = "") {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto(`/${query}`, { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Beta Research")).toBeVisible();
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Choose file…" }).click();
  await expect(page.getByRole("dialog").getByText("shops.csv")).toBeVisible();
}
const html = (page: Page, name: string) => page.locator("html").getAttribute(`data-e2e-${name}`);

test("a file is previewed with its problems and only the ticked rows are created", async ({ page }) => {
  await choose(page, "?importDelay=1500");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Not used from this file: password, ua")).toBeVisible();
  const row = (name: string) => dialog.getByRole("row").filter({ hasText: name });
  await expect(row("Shop One")).toContainText("http://203.0.113.1:80");
  await expect(row("Shop Two")).toContainText("No proxy (real IP)");
  await expect(row("Shop Two")).toContainText("The cookies cannot be read");
  const refused = row("A very long profile name");
  await expect(refused).toContainText("This type of proxy is not supported");
  await expect(refused).not.toContainText("No proxy");
  await expect(refused.getByRole("checkbox")).toBeDisabled();

  await dialog.getByLabel("Only rows with problems (3)").check();
  await expect(row("Shop One")).toHaveCount(0);
  await dialog.getByLabel("Only rows with problems (3)").uncheck();
  await expect(row("Shop Two")).toContainText("would use your real IP");
  await expect(dialog.getByLabel("Create Shop Two (row 3)")).not.toBeChecked();
  expect(await html(page, "file-rows")).toBeNull();

  // All together is never more than what was ticked at the start.
  const realIp = dialog.getByText("Profiles that will use your real IP: 1");
  await expect(realIp).toHaveCount(0);
  await dialog.getByLabel("2 of 3 selected").uncheck();
  await dialog.getByLabel("0 of 3 selected").check();
  await expect(dialog.getByLabel("Create Shop Two (row 3)")).not.toBeChecked();
  await dialog.getByLabel("Create Shop Two (row 3)").check();
  await expect(realIp).toBeVisible();
  await dialog.getByLabel("Create Shop Two (row 3)").uncheck();

  await dialog.getByRole("button", { name: "Create 2 profiles" }).click();
  await expect(dialog.getByRole("status")).toHaveText("Rows done: 1 of 2");
  await expect(dialog.getByRole("progressbar", { name: "Import profiles" })).toBeVisible();
  await expect(dialog.getByRole("button", { name: /Cancel|Close/ })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeVisible();

  await expect(dialog.getByRole("status")).toHaveText("Imported 1 profile");
  await expect(dialog.getByRole("listitem")).toHaveText("5. Shop Four: The profile could not be saved. Nothing of it was kept.");
  expect(await html(page, "file-rows")).toBe("[2,5]");
  await dialog.getByRole("button", { name: "Close" }).last().click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Imported 2")).toBeVisible();
});

test("a thousand rows are paged and ticked together", async ({ page }) => {
  await choose(page, "?e2e=profile-file-large");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("row")).toHaveCount(51);
  await expect(dialog.getByText("Page 1 of 20 · 1000 profiles")).toBeVisible();
  await expect(dialog.getByText("Profiles that will use your real IP: 996")).toBeVisible();
  await dialog.getByLabel("998 of 999 selected").uncheck();
  await expect(dialog.getByRole("button", { name: "Create 0 profiles" })).toBeDisabled();
  await dialog.getByLabel("Create Shop One (row 2)").check();
  await expect(dialog.getByRole("button", { name: "Create 1 profile" })).toBeEnabled();
});

test("profiles can still be imported from the clipboard", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await page.getByRole("button", { name: "Import from clipboard" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("Clipboard is empty")).toBeVisible();
});
