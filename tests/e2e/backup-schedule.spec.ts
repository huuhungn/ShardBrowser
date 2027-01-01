import { expect, test, type Page } from "@playwright/test";

async function openCard(page: Page) {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto("/", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  const card = page.locator("#settings-backups");
  await expect(card.getByRole("button", { name: "New profile from a backup…" })).toBeVisible();
  return card;
}

async function typePassphrase(page: Page, value: string, repeat: boolean) {
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Passphrase", { exact: true }).fill(value);
  if (repeat) await dialog.getByLabel("Repeat passphrase").fill(value);
  await dialog.getByRole("button", { name: "Continue" }).click();
  await expect(dialog).toHaveCount(0);
}

const backendChanged = (page: Page) => page.evaluate(() =>
  (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a: unknown) => Promise<void> } })
    .__TAURI_INTERNALS__.invoke("plugin:event|emit", { event: "store-changed", payload: "backups" }));

test("automatic backups are set up, run now, changed and turned off", async ({ page }) => {
  const card = await openCard(page);
  const button = (name: string) => card.getByRole("button", { name, exact: true });
  await expect(card.getByRole("status")).toHaveText("off");
  await expect(button("Turn on")).toBeDisabled();

  await button("Choose folder…").click();
  await expect(card.getByText("Existing-MCP")).toBeVisible();
  await button("Set passphrase…").click();
  await typePassphrase(page, "correct horse", true);
  await button("Turn on").click();
  await expect(card.getByRole("status")).toHaveText("on");

  await button("Back up now").click();
  await backendChanged(page);
  await expect(card.getByText("Profiles with a tested backup: 1")).toBeVisible();
  await expect(card.getByText("Waiting for their browser to close: 1")).toBeVisible();
  await expect(card.getByText("Beta Research was not backed up")).toContainText("disk full");
  await expect(card.getByRole("alert")).toHaveText("needs attention");

  // What is not saved yet survives a reload of the data, and is saved on asking.
  await card.getByLabel("Starts at").fill("04:30");
  await expect(button("Back up now")).toBeDisabled();
  await backendChanged(page);
  await expect(card.getByLabel("Starts at")).toHaveValue("04:30");
  await button("Save").click();
  await expect(button("Save")).toHaveCount(0);
  await expect(button("Back up now")).toBeEnabled();

  await button("Turn off").click();
  await expect(card.getByRole("status")).toHaveText("off");
  await expect(card.getByText("Existing-MCP")).toBeVisible();
});

test("a backup file becomes a new profile", async ({ page }) => {
  const card = await openCard(page);
  const restore = card.getByRole("button", { name: "New profile from a backup…" });
  await restore.click();
  await typePassphrase(page, "wrong horse", false);
  await expect(page.getByText("could not open backup")).toBeVisible();
  await restore.click();
  await typePassphrase(page, "correct horse", false);
  await expect(page.getByText("Profile “Shop” was made from the backup")).toBeVisible();
});
