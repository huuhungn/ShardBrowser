import { expect, test, type Page } from "@playwright/test";

// A proxied profile whose proxy exits from this computer's own IP is not started
// behind the operator's back: the launcher says so and offers two ways on.
const NAME = "VN Automation 001 - No Proxy";

async function open(page: Page) {
  await page.goto("/?e2e=exit-ip", { waitUntil: "domcontentloaded" });
  await expect(page.getByText(NAME).first()).toBeVisible();
}

const start = (page: Page) => page.getByRole("button", { name: `Start profile ${NAME}` });
const count = (page: Page, key: string) => page.locator("html").getAttribute(`data-e2e-${key}`);

test("a launch that would show the real IP asks first, and Cancel starts nothing", async ({ page }) => {
  await open(page);
  await start(page).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Proxy shows your real IP");
  await expect(dialog).toContainText("203.0.113.9");
  await expect(dialog.getByRole("button", { name: "Open with real IP this time" })).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Disable this check for this profile" })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);
  expect(await count(page, "launches")).toBe("1");
  expect(await count(page, "real-ip-launches")).toBeNull();
});

test("Open with real IP this time launches once and keeps the check on", async ({ page }) => {
  await open(page);
  await start(page).click();
  await page.getByRole("dialog").getByRole("button", { name: "Open with real IP this time" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(await count(page, "real-ip-launches")).toBe("1");
  expect(await count(page, "launches")).toBe("2");

  // Not remembered: the next start is stopped again.
  await start(page).click();
  await expect(page.getByRole("dialog")).toContainText("Proxy shows your real IP");
});

test("Disable this check for this profile turns it off and launches", async ({ page }) => {
  await open(page);
  await start(page).click();
  await page.getByRole("dialog").getByRole("button", { name: "Disable this check for this profile" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  // One refused launch, one that went through, and no override used.
  expect(await count(page, "launches")).toBe("2");
  expect(await count(page, "real-ip-launches")).toBeNull();

  // Off for this profile from now on; the row menu offers to turn it back on.
  await start(page).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(await count(page, "launches")).toBe("3");
  await page.getByText(NAME).first().click({ button: "right" });
  await page.getByText("Turn real-IP check on").click();
  await expect(page.getByText("Real-IP check is on for this profile.")).toBeVisible();
});

test("a queued proxy-location warning shows as a notice and blocks nothing", async ({ page }) => {
  await open(page);
  const queue = (to: string) => page.evaluate(async (dest) => {
    const w = window as unknown as {
      __e2eLocationWarnings?: { profile_id: string; name: string; from: string; to: string }[];
      __TAURI_INTERNALS__: { invoke: (cmd: string, args: object) => Promise<unknown> };
    };
    (w.__e2eLocationWarnings ??= []).push({ profile_id: "profile-alpha", name: "VN Automation 001 - No Proxy", from: "United States", to: dest });
    await w.__TAURI_INTERNALS__.invoke("plugin:event|emit", { event: "location-changed", payload: null });
  }, to);
  await queue("Germany");
  await expect(page.getByText("proxy location changed (United States -> Germany). Reopen the profile so timezone/geo match.")).toBeVisible();
  expect(await count(page, "launches")).toBeNull();
  // The window gaining focus asks the backend to look again.
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect.poll(() => count(page, "location-rechecks")).not.toBeNull();
});
