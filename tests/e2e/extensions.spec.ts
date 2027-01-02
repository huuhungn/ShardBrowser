import { expect, test, type Page } from "@playwright/test";

// Extensions: the library says what each one may do and who loads it, the
// market adds from the Web Store, and a dialog picks the profiles.
const ADBLOCK = "a".repeat(32);
const ALURA = "b".repeat(32);
const plain = { all_sites: false, sites: [], permissions: [] };
const entry = (id: string, name: string, more: object = {}) => ({
  id, name, version: "1.0", description: `${name} text`, icon: null, size_bytes: 2048,
  controls_proxy: false, store_id: "", everywhere: false, access: plain, ...more,
});

async function open(page: Page, state: Record<string, unknown>) {
  await page.addInitScript((s) => Object.assign(window, s), state);
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Extensions", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Extensions", exact: true })).toBeVisible();
}
const card = (page: Page, name: string) => page.getByRole("article", { name, exact: true });
const choose = (page: Page) => page.getByRole("dialog");

test("the library names what an extension may do and where it came from", async ({ page }) => {
  await open(page, {
    __e2eExtensions: [
      entry("one", "Ad Block", { store_id: ADBLOCK, access: { all_sites: true, sites: [], permissions: ["cookies", "storage"] } }),
      entry("two", "My Helper", { access: { all_sites: false, sites: ["https://*.etsy.com/*"], permissions: [] } }),
    ],
  });
  await expect(page.getByRole("tab", { name: "My extensions (2)" })).toHaveAttribute("aria-selected", "true");
  await expect(card(page, "Ad Block")).toContainText("Can: read and change every site; read and change cookies");
  await expect(card(page, "Ad Block").getByRole("button", { name: "Web Store" })).toBeVisible();
  await expect(card(page, "My Helper")).toContainText("Can: read and change etsy.com");
  await expect(card(page, "My Helper")).toContainText("Own file");
});

test("picking profiles saves only the changes, and a running profile stays as it is", async ({ page }) => {
  await open(page, { __e2eExtensions: [entry("one", "Ad Block")] });
  await card(page, "Ad Block").getByRole("button", { name: "Choose profiles" }).click();
  await expect(choose(page).getByText("Running, close it first")).toBeVisible();
  const boxes = choose(page).getByRole("listitem").getByRole("checkbox");
  const total = await boxes.count();
  await expect(choose(page).getByRole("listitem").filter({ hasText: "Running" }).getByRole("checkbox")).toBeDisabled();

  await choose(page).getByRole("checkbox", { name: "Select all shown" }).check();
  await expect(choose(page).getByText(`${total - 1} of ${total} selected`)).toBeVisible();
  await choose(page).getByRole("button", { name: "Save" }).click();
  await expect(choose(page)).toHaveCount(0);
  await expect(card(page, "Ad Block").getByRole("button", { name: `Profiles: ${total - 1}` })).toBeVisible();
});

test("every profile is one switch", async ({ page }) => {
  await open(page, { __e2eExtensions: [entry("one", "Ad Block")] });
  const every = card(page, "Ad Block").getByRole("checkbox", { name: "Every profile" });
  await every.check();
  await expect(every).toBeChecked();
  await card(page, "Ad Block").getByRole("button", { name: "Choose profiles" }).click();
  await expect(choose(page).getByText(/^Every profile loads it/)).toBeVisible();
  await expect(choose(page).getByRole("listitem")).toHaveCount(0);
});

test("a folder has a set of its own, shown in its rows and dropped with the folder", async ({ page }) => {
  await open(page, { __e2eExtensions: [entry("one", "Ad Block"), entry("two", "Shop Research", { everywhere: true })] });
  await page.getByRole("button", { name: "Extensions by folder" }).click();
  await expect(choose(page).getByRole("checkbox", { name: "Shop Research" })).toBeDisabled();
  await choose(page).getByRole("checkbox", { name: "Ad Block" }).check();
  await choose(page).getByRole("button", { name: "Save" }).click();
  await expect(choose(page)).toHaveCount(0);
  const line = card(page, "Ad Block").getByText(/^Folders: /);
  const folder = (await line.textContent())!.replace("Folders: ", "");

  // The dialog of the extension shows the same, and its profiles are not picked one by one.
  await card(page, "Ad Block").getByRole("button", { name: /^Profiles: / }).click();
  await expect(choose(page).getByRole("group", { name: "Whole folders" }).getByRole("checkbox", { name: folder })).toBeChecked();
  const mine = choose(page).getByRole("listitem").filter({ hasText: `By folder “${folder}”` }).getByRole("checkbox");
  await expect(mine.first()).toBeChecked();
  await expect(mine.first()).toBeDisabled();
  await choose(page).getByRole("button", { name: "Cancel" }).click();

  // The rows show what each profile loads, and a deleted folder takes its set along.
  await page.getByRole("button", { name: "Browsers", exact: true }).click();
  await expect(page.getByRole("img", { name: "Loads: Ad Block, Shop Research" }).first()).toBeVisible();
  await expect(page.getByRole("img", { name: "Loads: Shop Research" }).first()).toBeVisible();
  const tab = page.getByRole("button", { name: new RegExp(`^${folder}\\s*\\d+$`) });
  await tab.click({ button: "right" });
  await page.getByText("Extensions of this folder…").click();
  await expect(choose(page).getByRole("checkbox", { name: "Ad Block" })).toBeChecked();
  await choose(page).getByRole("button", { name: "Cancel" }).click();
  await tab.click({ button: "right" });
  await page.getByText("Delete folder…").click();
  await expect(choose(page)).toContainText("will no longer load through the folder: Ad Block.");
  await choose(page).getByRole("button", { name: "Keep profiles" }).click();
  await expect(page.getByRole("img", { name: "Loads: Ad Block, Shop Research" })).toHaveCount(0);
});

test("an update that asks for more access waits for a yes", async ({ page }) => {
  await open(page, {
    __e2eExtensions: [entry("one", "Ad Block", { store_id: ADBLOCK })],
    __e2eExtensionUpdates: { one: { version: "2.0", asks_for: { all_sites: true, sites: [], permissions: [] } } },
  });
  const update = card(page, "Ad Block").getByRole("button", { name: "Update to 2.0" });
  await update.click();
  await expect(choose(page)).toContainText("read and change every site");
  await choose(page).getByRole("button", { name: "Keep the old version" }).click();
  await expect(card(page, "Ad Block")).toContainText("v1.0");

  await update.click();
  await choose(page).getByRole("button", { name: "Allow and update" }).click();
  await expect(card(page, "Ad Block")).toContainText("v2.0");
  await expect(update).toHaveCount(0);
});

test("the market starts with picks by trade, and a search adds from the store", async ({ page }) => {
  const item = { description: "Etsy research", icon_url: "store/one", rating: 4.7, ratings: 1200, users: 90000, access: plain };
  await open(page, {
    __e2eMarket: [
      { ...item, id: ALURA, name: "Shop Research" },
      { ...item, id: ADBLOCK, name: "No Icon", icon_url: "store/gone" },
    ],
    __e2eMarketIcons: { "store/one": "data:image/gif;base64,R0lGODlhAQABAAAAACwAAAAAAQABAAA=" },
  });
  await page.getByRole("button", { name: "Browse the market" }).click();
  const all = await page.getByRole("article").count();
  await page.getByRole("button", { name: "Etsy", exact: true }).click();
  expect(await page.getByRole("article").count()).toBeLessThan(all);

  await page.getByRole("searchbox", { name: /^Search the Chrome Web Store/ }).fill("etsy");
  await page.keyboard.press("Enter");
  await expect(card(page, "Shop Research")).toContainText("4.7/5 (1.2K ratings) · 90K users");
  await expect(card(page, "Shop Research").locator("img")).toHaveAttribute("src", /^data:image/);
  // One the store did not give falls back to its letter.
  await expect(card(page, "No Icon").getByText("N", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Add Shop Research" }).click();
  await expect(choose(page)).toContainText("Who loads “Shop Research”");
  await choose(page).getByRole("button", { name: "Cancel" }).click();
  await expect(card(page, "Shop Research").getByRole("button", { name: "Added · choose profiles" })).toBeVisible();
});

test("a store page that cannot be read offers the way around it", async ({ page }) => {
  await open(page, {});
  await page.getByRole("tab", { name: "Market" }).click();
  await page.getByRole("searchbox", { name: /^Search the Chrome Web Store/ }).fill("etsy");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Could not read the Web Store" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  await page.getByRole("button", { name: "Back to the picks" }).click();
  await expect(page.getByRole("group", { name: "Categories" })).toBeVisible();
});

test("a removed extension is no longer waiting for its update", async ({ page }) => {
  await open(page, {
    __e2eExtensions: [entry("one", "Ad Block", { store_id: ADBLOCK }), entry("two", "Shop Research", { store_id: ALURA })],
    __e2eExtensionUpdates: { one: { version: "2.0" } },
  });
  await expect(page.getByText("Newer versions available: 1")).toBeVisible();
  await page.getByRole("button", { name: "Remove Ad Block" }).click();
  await choose(page).getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByText("Newer versions available: 1")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Update all" })).toHaveCount(0);
});
