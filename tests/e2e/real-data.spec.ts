import { expect, test } from "@playwright/test";

const open = async (page: import("@playwright/test").Page, lang = "en") => {
  await page.addInitScript((l) => localStorage.setItem("shardx.lang", l), lang);
  await page.goto("/?e2e=real-data");
  await expect(page.getByText("Lost Proxy")).toBeVisible();
};

test("a profile whose proxy was deleted does not read as a direct connection", async ({ page }) => {
  await open(page);
  const cell = page.getByTitle(/bound to a proxy that no longer exists/);
  await expect(cell).toHaveText("proxy deleted");
  await expect(page.getByText("— direct —").first()).toBeVisible();
  // Nor in the dialog the cell opens.
  await cell.click();
  await expect(page.getByRole("dialog").getByText("proxy deleted")).toBeVisible();
});

test("folders count upwards and fade where more are hidden", async ({ page }) => {
  await open(page);
  const tabs = page.getByRole("button", { name: /^Client \d+/ });
  expect((await tabs.allTextContents()).slice(0, 3)).toEqual(["Client 11", "Client 21", "Client 31"]);
  const row = tabs.first().locator("..");
  const fade = () => row.evaluate((e) => getComputedStyle(e).getPropertyValue("--fade-end"));
  await expect.poll(fade).not.toBe("0px");
  await row.evaluate((e) => { e.scrollLeft = e.scrollWidth; });
  await expect.poll(fade).toBe("0px");
});

test("filters that match nothing say so and can be cleared from the table", async ({ page }) => {
  await open(page);
  const toggle = page.getByRole("button", { name: "Filters", exact: true });
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.getByText("Any status").click();
  await page.getByText("Running", { exact: true }).last().click();
  await expect(page.getByText("No profile matches the filters you set.")).toBeVisible();
  await expect(page.getByText("No profiles yet")).toHaveCount(0);

  // An open list takes the first Escape.
  await page.getByText("Any connection").click();
  await page.keyboard.press("Escape");
  await expect(page.getByText("Through a proxy")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Filters.*1/ })).toHaveAttribute("aria-expanded", "true");
  // Escape closes the panel and gives focus back to its button.
  await page.keyboard.press("Escape");
  const active = page.getByRole("button", { name: /Filters.*1/ });
  await expect(active).toHaveAttribute("aria-expanded", "false");
  await expect(active).toBeFocused();

  // Escape in the search box is the search box's own.
  await active.click();
  await page.keyboard.press("Control+k");
  await page.keyboard.press("Escape");
  await expect(active).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Escape");

  await page.locator("main").getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByText("Lost Proxy")).toBeVisible();
});

test("the smallest window keeps the whole sidebar reachable", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 660 });
  await open(page, "vi");
  const aside = page.locator("aside");
  await expect(aside.getByRole("button").last()).toBeInViewport({ ratio: 1 });
  // Without scrolling: a page nobody can see is a page nobody finds.
  await expect(aside.locator("nav button").last()).toBeInViewport({ ratio: 0.95 });
  const main = page.locator("main");
  expect(await main.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(0);
});
