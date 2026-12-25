import { expect, test, type Page } from "@playwright/test";

// What a launch resolved, where each proxy and profile leaves from, and the
// new-profile proxy choice. The "proxy-ux" fixture: Alpha (auto fields) and
// Gamma (fixed fields) share one exit IP; Beta has no proxy.
const ALPHA = "VN Automation 001 - No Proxy";
const GAMMA = "Gamma Fixed Locale";
const BETA = "Beta Research";

async function open(page: Page) {
  await page.goto("/?e2e=proxy-ux", { waitUntil: "domcontentloaded" });
  await expect(page.getByText(ALPHA).first()).toBeVisible();
}

const row = (page: Page, name: string) =>
  page.locator(".t-cols").filter({ has: page.getByText(name, { exact: true }) });
const edit = (page: Page, name: string) => page.getByRole("button", { name: `Edit profile ${name}` }).click();

test("profile rows show the exit country and warn when two profiles share an exit IP", async ({ page }) => {
  await open(page);
  await expect(row(page, ALPHA).getByTestId("row-exit-country")).toContainText("US");
  // The last launch's country wins over the proxy's own label (DE).
  await expect(row(page, GAMMA).getByTestId("row-exit-country")).toContainText("DE");
  for (const name of [ALPHA, GAMMA]) {
    const badge = row(page, name).getByTestId("row-shared-exit");
    await expect(badge).toHaveText("Shared IP");
    await expect(badge).toHaveAttribute("title", /198\.51\.100\.7 is the exit IP of .*VN Automation 001 - No Proxy.*Gamma Fixed Locale/);
  }
  // A direct profile has no exit to compare, and nothing blocks the rows.
  await expect(row(page, BETA).getByTestId("row-shared-exit")).toHaveCount(0);
  await expect(row(page, BETA)).toContainText("— direct —");
});

test("proxy rows show the last known exit IP and country, and a test refreshes them", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Proxies" }).click();
  const us = page.locator(".p-cols").filter({ hasText: "US Sanitize 1" });
  await expect(us).toContainText("203.0.113.10");
  await expect(us).toContainText("New York");
  await expect(us).toContainText("US");
  await expect(page.locator(".p-cols").filter({ hasText: "HMA Germany" })).toContainText("198.51.100.7");

  await us.getByRole("button", { name: "Test TCP + UDP + geo" }).click();
  await expect(us).toContainText("203.0.113.55");
  await expect(us).toContainText("Chicago");
  await expect(us).not.toContainText("New York");
});

test("the editor says what auto resolved to and what a fixed field really became", async ({ page }) => {
  await open(page);
  await edit(page, ALPHA);
  const values = page.getByTestId("resolved-values");
  await expect(values).toContainText("Timezone: auto: from proxy IP at launch · Last launch: Pacific/Honolulu");
  await expect(values).toContainText("Language: auto: from proxy IP at launch · Last launch: en-US");
  await expect(values).toContainText("Voices at last launch: Microsoft Zira - English (United States)");
  await expect(page.getByTestId("resolved-exit")).toContainText("US · 198.51.100.7");
  await expect(page.getByText("Geolocation: auto: from proxy IP at launch · Last launch: 21.31, -157.86")).toBeVisible();
  await expect(page.getByTestId("resolved-fallback")).toHaveCount(0);
  await page.getByRole("button", { name: "Cancel" }).click();

  // Gamma pins timezone and language, and its last launch used others; it also
  // fell back to the latest proxy test, which the editor says.
  await edit(page, GAMMA);
  const gamma = page.getByTestId("resolved-values");
  await expect(gamma).toContainText("Timezone: Last launch used: Europe/Berlin");
  await expect(gamma).toContainText("Language: Last launch used: de-DE");
  await expect(gamma).not.toContainText("auto: from proxy IP");
  await expect(page.getByTestId("resolved-fallback")).toContainText("the latest proxy test");
});

test("an unlaunched profile says its auto values are resolved at the first launch", async ({ page }) => {
  await open(page);
  await edit(page, BETA);
  await expect(page.getByTestId("resolved-values")).toContainText(
    "Timezone: auto: from your own IP at launch · Resolved at the first launch",
  );
  await expect(page.getByTestId("resolved-exit")).toHaveCount(0);
});

test("a new profile starts with no proxy, labelled, and one click picks a saved proxy with auto locale", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "New profile" }).click();
  await expect(page.getByRole("combobox").filter({ hasText: "no proxy (real IP)" })).toBeVisible();
  const picks = page.getByTestId("new-profile-proxy-picks");
  await expect(picks).toContainText("This profile uses your real IP");

  // Manual coordinates chosen first: picking a proxy hands them back to the proxy.
  await page.getByText("Manual coords", { exact: true }).click();
  await expect(page.getByText("Latitude")).toBeVisible();
  await picks.getByRole("button", { name: "Use HMA Germany" }).click();
  await expect(page.getByTestId("new-profile-proxy-picks")).toHaveCount(0);
  await expect(page.getByText("Picking a proxy sets timezone, language and geolocation to auto")).toBeVisible();
  await expect(page.getByTestId("resolved-values")).toContainText("Timezone: auto: from proxy IP at launch");

  await page.getByLabel("Profile name").fill("Proxied new");
  await page.getByRole("button", { name: "Create profile" }).click();
  await expect(page.getByText("Proxied new").first()).toBeVisible();
  const saved = JSON.parse((await page.locator("html").getAttribute("data-e2e-saved-locale")) ?? "null");
  expect(saved).toEqual({
    proxy_id: "proxy-hma",
    timezone: "auto",
    language: "auto",
    geolocation: { mode: "auto" },
  });
});

test("an existing profile keeps its locale when its proxy changes, and the old launch is not shown against the new proxy", async ({ page }) => {
  await open(page);
  await edit(page, GAMMA);
  await expect(page.getByTestId("resolved-exit")).toBeVisible();
  await page.getByRole("combobox").filter({ hasText: "HMA Germany" }).click();
  await page.getByRole("listbox").getByRole("button", { name: /US Sanitize 1/ }).click();
  await expect(page.getByTestId("resolved-stale")).toContainText("used a different proxy");
  await expect(page.getByTestId("resolved-values")).not.toContainText("Last launch used");
  await expect(page.getByTestId("resolved-exit")).toHaveCount(0);
  await expect(page.getByTestId("resolved-fallback")).toHaveCount(0);
  await expect(page.getByText("Picking a proxy sets timezone")).toHaveCount(0);
});

test("the new-profile quick picks rank tested proxies first, skip failed ones and stop at four", async ({ page }) => {
  await page.goto("/?e2e=proxy-picks", { waitUntil: "domcontentloaded" });
  await page.getByRole("button", { name: "New profile" }).click();
  const picks = page.getByTestId("new-profile-proxy-picks");
  await expect(picks.getByRole("button")).toHaveText([
    "Use Good One", "Use Good Two", "Use Good Three", "Use Untested One",
  ]);
  await expect(picks).not.toContainText("Dead Proxy");
  await expect(picks).not.toContainText("Untested Two");
});

test("distributing numbers each profile by the proxy it gets, not by its row", async ({ page }) => {
  await page.goto("/?e2e=proxy-picks");
  await page.getByRole("button", { name: "Proxies" }).click();
  await page.getByRole("checkbox", { name: "Select all on this page" }).check();
  await page.getByRole("button", { name: "Distribute" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText("All profiles", { exact: true }).click();
  const row = (name: string) => dialog.locator("label", { hasText: name });
  await expect(row("Beta Research")).toHaveText("2Beta Research");
  await expect(dialog.getByRole("button", { name: "Bind 2" })).toBeEnabled();

  // The first profile left out, the second one gets the first proxy.
  await row("VN Automation 001").click();
  await expect(row("Beta Research")).toHaveText("1Beta Research");
  await expect(row("VN Automation 001")).toHaveText("VN Automation 001 - No Proxy");
  await expect(dialog.getByText("Profiles · 1 of 2")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Bind 1" })).toBeEnabled();
});

test("a reload behind the distribute dialog leaves unticked profiles unticked", async ({ page }) => {
  await page.goto("/?e2e=proxy-picks");
  await page.getByRole("button", { name: "Proxies" }).click();
  // As the REST API does it: profiles appear, then the windows are told.
  const create = (names: string[]) => page.evaluate(async (names) => {
    const { invoke } = (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> } }).__TAURI_INTERNALS__;
    for (const name of names) await invoke("profile_save", { payload: { name } });
    await invoke("plugin:event|emit", { event: "store-changed", payload: "profiles" });
  }, names);
  await create(["Shop 1", "Shop 2", "Shop 3"]);
  await page.getByRole("checkbox", { name: "Select all on this page" }).check();
  await page.getByRole("button", { name: "Distribute" }).click();
  const dialog = page.getByRole("dialog");
  const row = (name: string) => dialog.locator("label", { hasText: name });
  await expect(row("Shop 3")).toHaveText("4Shop 3");

  // Another scope is another list: everything on it is ticked. The same one is not,
  // nor is the same folder, and the caption is no button.
  await row("Shop 1").click();
  await dialog.getByText("Without a proxy", { exact: true }).click();
  await expect(row("Shop 2")).toHaveText("2Shop 2");
  await dialog.getByRole("combobox").click();
  await page.getByRole("option", { name: "every folder" }).click();
  await expect(page.getByRole("option")).toHaveCount(0);
  await expect(row("Shop 2")).toHaveText("2Shop 2");
  await dialog.getByText("All profiles", { exact: true }).click();
  await expect(dialog.getByText("Profiles · 5 of 5")).toBeVisible();
  await row("Shop 1").click();
  await dialog.getByText("Apply to", { exact: true }).click();
  await expect(dialog.getByText("Profiles · 4 of 5")).toBeVisible();
  await dialog.getByText("Without a proxy", { exact: true }).click();
  await expect(dialog.getByText("Profiles · 4 of 4")).toBeVisible();

  await row("Beta Research").click();
  await row("Shop 2").click();
  // The new row shows that the list has been read again.
  await create(["Shop 4"]);
  await expect(row("Shop 4")).toHaveText("3Shop 4");
  await expect(row("Beta Research")).toHaveText("Beta Research");
  await expect(row("Shop 2")).toHaveText("Shop 2");

  await dialog.getByRole("button", { name: "Bind 3" }).click();
  await expect(dialog).toHaveCount(0);
  const binds = JSON.parse((await page.locator("html").getAttribute("data-e2e-binds"))!);
  expect(binds).toEqual([
    ["profile-created-1", "pick-dead"],
    ["profile-created-3", "pick-new-1"],
    ["profile-created-4", "pick-new-2"],
  ]);
});
