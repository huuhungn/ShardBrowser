// What a launcher left open for days has to keep right.
import { expect, test, type Page } from "@playwright/test";

const backend = (page: Page, command: string, args: unknown) =>
  page.evaluate(([c, a]) => (window as unknown as {
    __TAURI_INTERNALS__: { invoke: (c: string, a: unknown) => Promise<unknown> };
  }).__TAURI_INTERNALS__.invoke(c as string, a), [command, args] as const);

const storeChanged = (page: Page) =>
  backend(page, "plugin:event|emit", { event: "store-changed", payload: "proxies" });

const open = (page: Page, section: string) =>
  page.getByRole("button", { name: section, exact: true }).first().click();

const count = (page: Page, name: string) =>
  page.evaluate((key) => Number(document.documentElement.dataset[key] ?? 0), `e2e${name}`);

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 1720, height: 1000 });
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
});

test("an update published while the launcher is open shows up without a restart", async ({ page }) => {
  await page.clock.install();
  await page.goto("/?update=later");
  await expect(page.getByText("up to date", { exact: true })).toBeVisible();
  await page.clock.fastForward("05:00:00");
  expect(await count(page, "UpdateChecks")).toBe(1);
  await page.clock.fastForward("01:30:00");
  await expect(page.getByText("Update available → v0.1.29")).toBeVisible();
  // Found: the choice is the operator's now, so it stops asking.
  await page.clock.fastForward("13:00:00");
  expect(await count(page, "UpdateChecks")).toBe(2);
});

test("a launcher that starts before the network is up finds the update later", async ({ page }) => {
  await page.clock.install();
  await page.goto("/?update=offline-first");
  await expect(page.getByText("update check needs attention")).toBeVisible();
  await page.clock.fastForward("00:31:00");
  await expect(page.getByText("Update available → v0.1.29")).toBeVisible();
});

test("a proxy test made through the API shows on the page and after coming back to it", async ({ page }) => {
  await page.goto("/?e2e=proxy-ux");
  await open(page, "Proxies");
  await expect(page.getByRole("checkbox", { name: /^Select proxy/ }).first()).toBeAttached();
  await expect(page.getByText("203.0.113.55")).toHaveCount(0);
  const [first, second] = (await backend(page, "proxy_list", {})) as { id: string }[];

  await backend(page, "proxy_full_test", { entry: first });
  await storeChanged(page);
  await expect(page.getByText("203.0.113.55")).toHaveCount(1);

  await open(page, "Browsers");
  await backend(page, "proxy_full_test", { entry: second });
  await storeChanged(page);
  await open(page, "Proxies");
  await expect(page.getByText("203.0.113.55")).toHaveCount(2);
});

test("a profile changed while its page was closed is current when it opens again", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("VN Automation 001 - No Proxy")).toBeVisible();
  await open(page, "Extensions");
  const [profile] = (await backend(page, "profile_list", {})) as { id: string }[];
  await backend(page, "profile_set_tags", { id: profile.id, tags: ["from-the-api"] });
  await open(page, "Browsers");
  await expect(page.getByText("from-the-api").first()).toBeVisible();
});

test("Stop also cancels the profile a bulk launch is starting", async ({ page }) => {
  await page.goto("/?e2e=slow-launch");
  await page.getByLabel("Select all profiles on this page").check({ force: true });
  const bar = page.getByText(/^\d+ selected$/).locator("..");
  await bar.getByRole("button", { name: "Launch" }).click();
  // The row says it is starting, as it does for its own Start button.
  await expect(page.getByRole("button", { name: /^Start profile/ }).filter({ hasText: "Cancel" })).toHaveCount(1);
  await bar.getByRole("button", { name: "Stop" }).click();
  await expect(page.getByRole("button", { name: /^Start profile/ }).filter({ hasText: "Cancel" })).toHaveCount(0);
  expect(await count(page, "Launches")).toBe(1);
  await expect(page.locator(".toast-err")).toHaveCount(0);
});

test("ticking rows again does not bring a called-off bulk launch back", async ({ page }) => {
  await page.goto("/?e2e=slow-launch");
  const selectAll = page.getByLabel("Select all profiles on this page");
  await selectAll.check({ force: true });
  const bar = page.getByText(/^\d+ selected$/).locator("..");
  await bar.getByRole("button", { name: "Launch" }).click();
  await expect.poll(() => count(page, "Launches")).toBe(1);
  await bar.getByRole("button", { name: "Clear" }).click();
  await selectAll.check({ force: true });
  // The launch that was under way ends only now, with its rows ticked again.
  await backend(page, "launch_cancel", {});
  await expect(page.getByRole("button", { name: /^Start profile/ }).filter({ hasText: "Cancel" })).toHaveCount(0);
  expect(await count(page, "Launches")).toBe(1);
  await expect(bar).toBeVisible();
});
