import { expect, test, type Page } from "@playwright/test";

async function open(page: Page, tags: Record<string, string[]> = {}) {
  await page.addInitScript((byProfile) => {
    localStorage.setItem("shardx.lang", "en");
    sessionStorage.setItem("e2e-tags", JSON.stringify({ byProfile, colors: {} }));
  }, tags);
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Beta Research")).toBeVisible();
}
const openCode = async (page: Page) => {
  await page.getByRole("button", { name: "More actions for profile Beta Research" }).click();
  await page.getByText("Two-factor code…").click();
};
const html = (page: Page, name: string) => page.locator("html").getAttribute(`data-e2e-${name}`);

test("a two-factor key is added, shows its code with the time left, and is removed", async ({ page }) => {
  await open(page);
  await openCode(page);
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Secret key").fill("not a key!");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog.getByText("This is not a two-factor key")).toBeVisible();

  await dialog.getByLabel("Secret key").fill("JBSW Y3DP EHPK 3PXP");
  await page.keyboard.press("Enter");
  await expect(dialog.getByRole("button", { name: "Copy code 287082" })).toHaveText("287 082");
  await expect(dialog.getByRole("timer")).toHaveAccessibleName(/^(21|20|19) seconds left$/);
  await dialog.getByRole("button", { name: "Copy", exact: true }).click();
  expect(await html(page, "clipboard")).toBe("287082");

  // Still there after the dialog was closed.
  await dialog.getByRole("button", { name: "Close" }).first().click();
  await expect(dialog).toHaveCount(0);
  await openCode(page);
  await expect(dialog.getByText("ACME: ops@example.com")).toBeVisible();
  await dialog.getByRole("button", { name: "Remove key" }).click();
  await page.getByRole("dialog").filter({ hasText: "keeps no copy" }).getByRole("button").last().click();
  await expect(dialog.getByLabel("Secret key")).toBeVisible();
});

test("a project runs over every profile of a tag and repeats only the one that failed", async ({ page }) => {
  await open(page, { "profile-alpha": ["shop"], "profile-beta": ["shop"] });
  await page.getByRole("button", { name: "Automation", exact: true }).click();
  await page.getByRole("button", { name: "New project" }).first().click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByRole("combobox", { name: "Run against" }).click();
  await page.getByRole("option", { name: "Tag: shop (2 profiles)" }).click();
  await page.getByRole("button", { name: "Run", exact: true }).click();

  const batch = page.getByRole("region", { name: "Run over 2 profiles" });
  await expect(batch.getByRole("status")).toContainText("1 passed, 1 failed");
  await expect(batch.getByRole("listitem").filter({ hasText: "Beta Research" })).toContainText("No button on the page");
  await batch.getByRole("button", { name: "Retry failed (1)" }).click();
  await expect(batch.getByRole("status")).toContainText("2 passed, 0 failed");
  // Alpha once and Beta twice, each closing the browser it opened.
  expect(await html(page, "automation-runs-closing")).toBe("3");
  expect(await html(page, "automation-runs-open")).toBeNull();

  // The rows belong to that project: another one shows none.
  await page.getByRole("main").getByRole("button", { name: "Close", exact: true }).click();
  await page.getByRole("button", { name: "New project" }).first().click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("button", { name: "Run", exact: true })).toBeEnabled();
  await expect(page.getByRole("region", { name: /^Run over/ })).toHaveCount(0);
});

test("an extension that can change the proxy says so, and only that one", async ({ page }) => {
  await page.addInitScript(() => {
    const entry = { version: "1.0", description: "", icon: "", path: "", size_bytes: 1, added_at: "@1", store_id: "", everywhere: false, access: { all_sites: false, sites: [], permissions: [] } };
    (window as unknown as { __e2eExtensions: object[] }).__e2eExtensions = [
      { ...entry, id: "a", name: "Proxy Switcher", controls_proxy: true },
      { ...entry, id: "b", name: "Reader", controls_proxy: false },
    ];
  });
  await open(page);
  await page.getByRole("button", { name: "Extensions", exact: true }).click();
  await expect(page.getByText("Reader", { exact: true })).toBeVisible();
  await expect(page.getByText(/^Can change the proxy/)).toHaveCount(1);
});

test("a browser that ends at start leaves its reason on screen", async ({ page }) => {
  await open(page);
  await page.evaluate(() =>
    (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a: unknown) => Promise<unknown> } })
      .__TAURI_INTERNALS__.invoke("plugin:event|emit", {
        event: "browser-died",
        payload: { id: "profile-beta", reason: "[[shardx:launch.endedAtStart|status=exit code: 1]]" },
      }));
  await expect(page.getByText(/Beta Research: The browser ended right after it started \(exit code: 1\)/)).toBeVisible();
});
