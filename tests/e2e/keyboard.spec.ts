import { expect, test, type Page } from "@playwright/test";

const ALPHA = "VN Automation 001 - No Proxy";

async function open(page: Page, path = "/", lang = "en") {
  await page.addInitScript((l) => localStorage.setItem("shardx.lang", l), lang);
  await page.goto(path, { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Beta Research")).toBeVisible();
}
const palette = (page: Page) => page.getByRole("combobox", { name: /Command palette|Bảng lệnh/ });
const options = (page: Page) => page.getByRole("listbox", { name: /Command palette|Bảng lệnh/ }).getByRole("option");
const launches = (page: Page) => page.locator("html").getAttribute("data-e2e-launches");

test("Ctrl+P starts a profile from any page", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.keyboard.press("Control+p");
  await expect(palette(page)).toBeFocused();
  await palette(page).fill("vn auto");
  await expect(options(page)).toHaveCount(1);
  await expect(options(page).first()).toContainText("Start");
  await page.keyboard.press("Enter");
  await expect(palette(page)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Browsers" })).toBeVisible();
  expect(await launches(page)).toBe("1");
});

test("a running profile is listed first and offers Stop, not Start", async ({ page }) => {
  await open(page);
  await page.keyboard.press("Control+p");
  await expect(options(page).first()).toContainText("Beta Research");
  await expect(options(page).first()).toContainText("Stop");
  // A bare Enter must not end a browser: the choice starts on the first idle one.
  await expect(options(page).nth(1)).toHaveAttribute("aria-selected", "true");
  await expect(options(page).nth(1)).toContainText("Start");
  expect(await launches(page)).toBeNull();
});

test("Ctrl+P again closes the palette and gives the focus back", async ({ page }) => {
  await open(page);
  const trigger = page.getByRole("button", { name: "Command palette" });
  await trigger.focus();
  await page.keyboard.press("Control+p");
  await expect(palette(page)).toBeFocused();
  await page.keyboard.press("Control+p");
  await expect(palette(page)).toHaveCount(0);
  await expect(trigger).toBeFocused();
});

test("Ctrl+Enter opens the editor even when the list hides the profile", async ({ page }) => {
  await open(page);
  await page.getByRole("searchbox").fill("Beta");
  await expect(page.getByText(ALPHA)).toBeHidden();
  await page.keyboard.press("Control+p");
  await palette(page).fill("vn");
  await page.keyboard.press("Control+Enter");
  await expect(page.locator(".inline-editor")).toBeVisible();
  await expect(page.locator(".row-expanded")).toContainText(ALPHA);
});

test("Ctrl+Enter shows an editor left open on another page of the list", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto("/?e2e=real-data", { waitUntil: "domcontentloaded" });
  const edit = async () => {
    await page.keyboard.press("Control+p");
    await palette(page).fill("Shop 24");
    await page.keyboard.press("Control+Enter");
  };
  await expect(page.getByText("Lost Proxy")).toBeVisible();
  await edit();
  await expect(page.locator(".row-expanded")).toContainText("Shop 24");
  const name = page.locator(".inline-editor input").first();
  await name.fill("Not saved yet");
  await page.getByRole("button", { name: "Page 1", exact: true }).click();
  await expect(page.locator(".row-expanded")).toHaveCount(0);
  await edit();
  await expect(page.locator(".row-expanded")).toContainText("Shop 24");
  await expect(page.locator(".inline-editor")).toBeInViewport();
  await expect(name).toHaveValue("Not saved yet");
});

test("Ctrl+Enter says so when the profile can no longer be read", async ({ page }) => {
  await open(page, "/?e2e=profile-gone");
  await page.keyboard.press("Control+p");
  await palette(page).fill("vn");
  await page.keyboard.press("Control+Enter");
  await expect(page.getByText("fixture profile is gone")).toBeVisible();
  await expect(page.locator(".inline-editor")).toHaveCount(0);
});

test("commands are found without accents and in either language", async ({ page }) => {
  await open(page, "/", "vi");
  await page.keyboard.press("Control+p");
  await palette(page).fill("thung rac");
  await expect(options(page).first()).toContainText("Thùng rác");
  await palette(page).fill("trash");
  await expect(options(page).first()).toContainText("Thùng rác");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Thùng rác" })).toHaveAttribute("aria-current", "page");
});

test("arrows wrap, Escape closes and gives the focus back", async ({ page }) => {
  await open(page);
  const trigger = page.getByRole("button", { name: "Command palette" });
  await trigger.focus();
  await page.keyboard.press("Enter");
  await expect(options(page).first()).toBeVisible();
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("ArrowUp");
  await expect(options(page).last()).toHaveAttribute("aria-selected", "true");
  await expect(options(page).last()).toBeInViewport();
  await page.keyboard.press("ArrowDown");
  await expect(options(page).first()).toHaveAttribute("aria-selected", "true");
  await palette(page).fill("zzzz");
  await expect(page.getByText(/zzzz/)).toBeVisible();
  await page.keyboard.press("Enter");
  await expect(palette(page)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette(page)).toHaveCount(0);
  await expect(trigger).toBeFocused();
});

test("the palette switches the theme and waits behind an open dialog", async ({ page }) => {
  await open(page);
  const before = await page.locator("html").getAttribute("data-theme");
  await page.keyboard.press("Control+p");
  await palette(page).fill("theme");
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).not.toHaveAttribute("data-theme", before!);

  await page.getByRole("button", { name: "From template" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Control+p");
  await expect(palette(page)).toHaveCount(0);
});

test("the row menu works from the keyboard and explains what it refuses", async ({ page }) => {
  await open(page);
  const more = page.getByRole("button", { name: "More actions for profile Beta Research" });
  await more.focus();
  await page.keyboard.press("Enter");
  const item = (name: string) => page.getByRole("menuitem", { name });
  await expect(item("Stop")).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(item("Edit").first()).toBeFocused();
  await page.keyboard.press("End");
  // Beta runs, so it cannot be deleted: reachable, but inert.
  await expect(item("Delete")).toBeFocused();
  await expect(item("Delete")).toHaveAttribute("aria-disabled", "true");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menu")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(more).toBeFocused();
});

test("a dialog takes the focus, keeps it and gives it back", async ({ page }) => {
  await open(page);
  const more = page.getByRole("button", { name: `More actions for profile ${ALPHA}` });
  await more.click();
  await page.getByRole("menuitem", { name: "Delete" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeFocused();
  for (let i = 0; i < 5; i++) {
    await page.keyboard.press("Tab");
    expect(await dialog.evaluate((d) => d.contains(document.activeElement) && d !== document.activeElement)).toBe(true);
  }
  await page.keyboard.press("Shift+Tab");
  expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(more).toBeFocused();
});

test("a new folder is typed and made with Enter, which does not open the dialog again", async ({ page }) => {
  await open(page);
  const add = page.getByRole("button", { name: "Create a new folder" });
  await add.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("Folder name")).toBeFocused();
  await page.keyboard.type("Shops");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: /^Shops/ })).toBeVisible();
  await expect(add).toBeFocused();
  await expect(dialog).toHaveCount(0);
});

test("column titles sort the profiles: up, down, then the default order", async ({ page }) => {
  // "Last run" is only shown on a wide window.
  await page.setViewportSize({ width: 1500, height: 839 });
  await open(page, "/?e2e=proxy-ux");
  const names = () => page.locator(".name-main").allTextContents();
  const first = await names();
  expect(first).toEqual([ALPHA, "Beta Research", "Gamma Fixed Locale"]);
  await page.getByRole("button", { name: "Sort by Name" }).click();
  expect(await names()).toEqual(first);
  await page.getByRole("button", { name: /^Name, sorted ascending/ }).click();
  // The pinned profile keeps its place.
  expect(await names()).toEqual([ALPHA, "Gamma Fixed Locale", "Beta Research"]);
  await page.getByRole("button", { name: /^Name, sorted descending/ }).click();
  expect(await names()).toEqual(first);
  // Beta never ran, so it is last whichever way "Last run" points.
  await page.getByRole("button", { name: "Sort by Last run" }).click();
  expect((await names()).at(-1)).toBe("Beta Research");
  await page.getByRole("button", { name: /^Last run, sorted ascending/ }).click();
  expect((await names()).at(-1)).toBe("Beta Research");
});

test("Escape in a searchable list closes the list, not the dialog around it", async ({ page }) => {
  await open(page, "/?e2e=proxy-ux");
  await page.locator(".row-wrapper, .t-cols").filter({ hasText: "Gamma" }).getByText("SOCKS5").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("combobox").click();
  const list = page.getByRole("listbox");
  await expect(list).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(list).toHaveCount(0);
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
});

test("proxy column titles sort the list the same way", async ({ page }) => {
  await open(page, "/?e2e=proxy-picks");
  await page.getByRole("button", { name: "Proxies" }).click();
  const names = () => page.locator(".p-cols .name-main").allTextContents();
  await expect(page.getByText("Dead Proxy")).toBeVisible();
  const added = await names();
  await page.getByRole("button", { name: "Sort by Name" }).click();
  expect(await names()).toEqual([...added].sort());
  await page.getByRole("button", { name: /^Name, sorted ascending/ }).click();
  expect(await names()).toEqual([...added].sort().reverse());
  // Failed and untested proxies have no speed: last in both directions.
  await page.getByRole("button", { name: "Sort by Test result" }).click();
  expect((await names()).slice(0, 3).every((n) => n.startsWith("Good"))).toBe(true);
  await page.getByRole("button", { name: /^Test result, sorted ascending/ }).click();
  expect((await names()).slice(0, 3).every((n) => n.startsWith("Good"))).toBe(true);
  await page.getByRole("button", { name: /^Test result, sorted descending/ }).click();
  expect(await names()).toEqual(added);
});

test("one profile becomes many, each with its own name and unused proxy", async ({ page }) => {
  await open(page, "/?e2e=proxy-picks");
  await page.getByRole("button", { name: `More actions for profile ${ALPHA}` }).click();
  await page.getByRole("menuitem", { name: "Make several copies…" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByLabel("How many")).toBeFocused();
  await dialog.getByLabel("Name").fill("Shop");
  await dialog.getByLabel("How many").fill("101");
  await expect(dialog.getByRole("button", { name: "Create" })).toBeDisabled();

  await dialog.getByLabel("How many").fill("7");
  await dialog.getByRole("combobox").click();
  await page.getByRole("option", { name: "A different unused proxy for each (5 unused)" }).click();
  await expect(dialog.getByRole("alert")).toContainText("Only 5 proxies are unused");
  await expect(dialog.getByRole("button", { name: "Create 7" })).toBeDisabled();

  // The failed proxy is not among them.
  await dialog.getByLabel("How many").fill("3");
  await expect(dialog.getByText("Shop 1 … Shop 3")).toBeVisible();
  await dialog.getByLabel("How many").press("Enter");
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Created 3 profiles")).toBeVisible();
  // Enter closed the dialog; it must not go on to press the button behind it.
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(page.locator(".name-main", { hasText: /^Shop [123]$/ })).toHaveCount(3);
  const made = JSON.parse((await page.locator("html").getAttribute("data-e2e-copies"))!) as { name: string; proxy_id: string }[];
  expect(made.map((c) => c.proxy_id)).toEqual(["pick-new-1", "pick-new-2", "pick-ok-1"]);

  // The next round goes on from the names that are taken.
  await page.getByRole("button", { name: `More actions for profile ${ALPHA}` }).click();
  await page.getByRole("menuitem", { name: "Make several copies…" }).click();
  await dialog.getByLabel("How many").fill("2");
  await dialog.getByLabel("Name").fill("shop");
  await expect(dialog.getByText("shop 4 … shop 5")).toBeVisible();
});

test("a copy gets no proxy whose connection another profile or copy has", async ({ page }) => {
  await open(page, "/?e2e=proxy-twins");
  await page.getByRole("button", { name: `More actions for profile ${ALPHA}` }).click();
  await page.getByRole("menuitem", { name: "Make several copies…" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("How many").fill("2");
  await dialog.getByRole("combobox").click();
  await page.getByRole("option", { name: "A different unused proxy for each (2 unused)" }).click();
  await dialog.getByRole("button", { name: "Create 2" }).click();
  await expect(dialog).toHaveCount(0);
  const made = JSON.parse((await page.locator("html").getAttribute("data-e2e-copies"))!) as { proxy_id: string }[];
  expect(made.map((c) => c.proxy_id)).toEqual(["free", "free-session"]);
});
