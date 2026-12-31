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
