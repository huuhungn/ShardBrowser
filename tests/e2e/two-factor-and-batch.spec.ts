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

test("an extension that can change the proxy says so, and only that one", async ({ page }) => {
  await page.addInitScript(() => {
    const entry = { version: "1.0", description: "", icon: "", path: "", size_bytes: 1, added_at: "@1" };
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
