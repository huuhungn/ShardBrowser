import { expect, test, type Page } from "@playwright/test";

// A proxy that goes through another one first. The "proxy-chain" fixture: Exit
// Tokyo and Exit Paris go through First Hop, Orphan through a deleted proxy.
async function open(page: Page) {
  await page.goto("/?e2e=proxy-chain", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Proxies" }).click();
  await expect(row(page, "Plain")).toBeVisible();
}

const row = (page: Page, name: string) =>
  page.locator(".p-cols").filter({ has: page.getByTitle("Click to rename").getByText(name, { exact: true }) });
const edit = (page: Page, name: string) => row(page, name).getByRole("button", { name: "Edit", exact: true }).click();
const via = (page: Page) => page.getByRole("combobox", { name: "Go through another proxy first" });
const save = (page: Page) => page.getByRole("button", { name: "Save", exact: true }).click();
const saved = async (page: Page) =>
  JSON.parse((await page.locator("html").getAttribute("data-e2e-saved-proxy")) ?? "null");

test("choosing a first proxy saves it, and taking it off saves none", async ({ page }) => {
  await open(page);
  await edit(page, "Plain");
  await expect(via(page)).toHaveText("None");
  await via(page).click();
  // Not itself, and nothing that already goes through another proxy.
  await expect(page.getByRole("option")).toHaveText(["None", "First Hop (first-hop.example:1080)"]);
  await page.getByRole("option", { name: /First Hop/ }).click();
  await save(page);
  await expect(row(page, "Plain").getByTestId("proxy-via")).toHaveText("via First Hop");
  expect((await saved(page)).via).toBe("first-hop");

  await edit(page, "Plain");
  await via(page).click();
  await page.getByRole("option", { name: "None" }).click();
  await save(page);
  await expect(row(page, "Plain").getByTestId("proxy-via")).toHaveCount(0);
  expect((await saved(page)).via).toBeUndefined();
});

test("renaming or editing a proxy keeps the one it goes through", async ({ page }) => {
  await open(page);
  await row(page, "Exit Tokyo").getByTitle("Click to rename").click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("Exit Osaka");
  await page.keyboard.press("Enter");
  await expect(row(page, "Exit Osaka").getByTestId("proxy-via")).toHaveText("via First Hop");
  expect(await saved(page)).toMatchObject({ id: "exit-tokyo", name: "Exit Osaka", via: "first-hop" });

  await edit(page, "Exit Osaka");
  await page.getByRole("textbox", { name: "Host", exact: true }).fill("new.example");
  await save(page);
  await expect(row(page, "Exit Osaka")).toContainText("new.example:1080");
  expect(await saved(page)).toMatchObject({ host: "new.example", via: "first-hop" });
});

test("a proxy that others go through cannot go through another", async ({ page }) => {
  await open(page);
  await edit(page, "First Hop");
  await expect(via(page)).toBeDisabled();
  await expect(page.getByText("2 other proxies already go through this one first.")).toBeVisible();
});

test("a deleted first proxy is shown as a problem and survives an unrelated edit", async ({ page }) => {
  await open(page);
  const mark = row(page, "Orphan").getByTestId("proxy-via");
  await expect(mark).toHaveText(/^First proxy deleted/);
  await expect(mark).toHaveAttribute("title", /cannot start/);

  await edit(page, "Orphan");
  await expect(via(page)).toHaveText(/^First proxy deleted/);
  await expect(via(page)).toHaveAccessibleDescription(/goes through first was deleted/);
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("Orphan 2");
  await save(page);
  await expect(row(page, "Orphan 2")).toBeVisible();
  expect((await saved(page)).via).toBe("proxy-deleted");
});

test("deleting says how many proxies go through the deleted ones", async ({ page }) => {
  await open(page);
  const dialog = page.getByRole("dialog");
  await row(page, "Plain").getByRole("button", { name: "Delete" }).click();
  await expect(dialog).toContainText("Delete this proxy?");
  await expect(dialog).not.toContainText("go through");
  await dialog.getByRole("button", { name: "Cancel" }).click();

  // A proxy deleted together with its first one is not left behind.
  for (const name of ["First Hop", "Exit Paris"]) await row(page, name).getByRole("checkbox").check({ force: true });
  await page.getByRole("button", { name: "Delete", exact: true }).first().click();
  await expect(dialog).toContainText("Delete 2 proxies? 1 other proxy goes through a proxy you are deleting.");
  await dialog.getByRole("button", { name: "Cancel" }).click();

  await row(page, "First Hop").getByRole("button", { name: "Delete" }).click();
  await expect(dialog).toContainText("2 other proxies go through a proxy you are deleting. They will stop working");
  await dialog.getByRole("button", { name: "Delete" }).click();
  await expect(row(page, "Exit Tokyo").getByTestId("proxy-via")).toHaveText(/^First proxy deleted/);
});

test("the details, the profile list and the launcher's own network know about the first proxy", async ({ page }) => {
  await open(page);
  await row(page, "Exit Tokyo").getByRole("button", { name: "Details + history" }).click();
  await expect(page.locator(".proxy-popover")).toContainText("via First Hop");

  await page.getByRole("button", { name: "Browsers" }).click();
  await expect(page.locator(".t-cols").getByTestId("proxy-via")).toHaveText("via First Hop");

  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("combobox", { name: "Connection" }).click();
  await expect(page.getByRole("option")).toHaveText([/^Direct/, /^Plain/, /^First Hop/]);
});

test("pasting a proxy that is already behind another one binds the stored one", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Browsers" }).click();
  await page.getByRole("button", { name: "New profile" }).click();
  await page.getByRole("combobox").filter({ hasText: "no proxy (real IP)" }).click();
  await page.getByRole("button", { name: "Create new proxy" }).click();
  await page.getByPlaceholder(/host:port/).fill("exit-tokyo.example:1080");
  await page.getByRole("button", { name: "Add and bind" }).click();
  await expect(page.getByRole("combobox").filter({ hasText: "Exit Tokyo" })).toBeVisible();
  // Nothing new was stored: a second copy would be reached without the first hop.
  expect(await saved(page)).toBeNull();
});
