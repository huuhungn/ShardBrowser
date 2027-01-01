import { expect, test, type Page } from "@playwright/test";

const PIXEL = "data:image/svg+xml;base64," + Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="5"/>').toString("base64");

async function open(page: Page, url = "/") {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "en"));
  await page.goto(url, { waitUntil: "domcontentloaded" });
  await expect(page.getByText("Beta Research")).toBeVisible();
}
const html = (page: Page, name: string) => page.locator("html").getAttribute(`data-e2e-${name}`);

test.use({ userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" });

test("the live view shows running profiles only, opens a window and keeps up with it", async ({ page }) => {
  await page.clock.install();
  await open(page);
  const switchBox = (await page.getByRole("tab", { name: "Live" }).locator("..").boundingBox())!;
  expect(switchBox.width).toBeLessThan(200); // as wide as its two words, on the row of the other buttons
  expect(switchBox.y).toBeCloseTo((await page.getByRole("button", { name: "New profile" }).boundingBox())!.y, -1);
  await page.getByRole("tab", { name: "Live" }).click();
  const tile = page.locator('[data-live="profile-beta"]');
  await expect(tile.getByText("Beta Research")).toBeVisible();
  await expect(tile.locator("img")).toBeVisible();
  await expect(page.locator("[data-live]")).toHaveCount(1); // the idle profile has no tile

  await tile.getByRole("button", { name: "Show the window of Beta Research" }).click();
  expect(await html(page, "shown-window")).toBe("profile-beta");

  // A new picture replaces the old one; a minimised window keeps the last one, marked.
  const set = (view: object) => page.evaluate((v) => {
    (window as unknown as { __e2eLiveViews: object }).__e2eLiveViews = { "profile-beta": v };
  }, view);
  await set({ state: "picture", stamp: "2", url: PIXEL });
  await page.clock.runFor(2_100);
  await expect(tile.locator("img")).toHaveAttribute("src", PIXEL);
  await set({ state: "minimized" });
  await page.clock.runFor(2_100);
  await expect(tile.getByText("Minimized")).toBeVisible();
  await expect(tile.locator("img")).toHaveAttribute("src", PIXEL);

  // Back on the list nothing is drawn any more.
  await page.getByRole("tab", { name: "List" }).click();
  const calls = await html(page, "live-views");
  await page.clock.runFor(6_000);
  expect(await html(page, "live-views")).toBe(calls);
});

test("the live view says so when the search hides every running profile", async ({ page }) => {
  await open(page);
  await page.getByRole("tab", { name: "Live" }).click();
  await page.getByPlaceholder("Search").fill("VN Automation");
  await expect(page.getByText("1 running, hidden by the folder, search or filters.")).toBeVisible();
  await page.getByRole("button", { name: "Show the list" }).click();
  await expect(page.getByText("VN Automation 001 - No Proxy")).toBeVisible();
});

test.describe("on Linux", () => {
  test.use({ userAgent: "Mozilla/5.0 (X11; Linux x86_64)" });
  test("there is no live view", async ({ page }) => {
    await open(page);
    await expect(page.getByRole("tab", { name: "Live" })).toHaveCount(0);
  });
});

test("the dark theme tints the Stop button and leaves error messages readable", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx-ui-kit-theme", "dark"));
  await open(page, "/?e2e=profile-gone");
  await page.keyboard.press("Control+p");
  await page.getByRole("combobox", { name: "Command palette" }).fill("vn");
  await page.keyboard.press("Control+Enter");
  const alert = page.getByRole("alert").filter({ hasText: "fixture profile is gone" });
  await expect(alert).toBeVisible();
  const { contrast, button, message } = await alert.evaluate((el) => {
    const draw = document.createElement("canvas").getContext("2d", { willReadFrequently: true })!;
    const over = (...colors: string[]) => {
      for (const color of colors) {
        draw.fillStyle = color;
        draw.fillRect(0, 0, 1, 1);
      }
      return [...draw.getImageData(0, 0, 1, 1).data].slice(0, 3);
    };
    const light = (rgb: number[]) => {
      const [r, g, b] = rgb.map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const words = [...el.querySelectorAll("div")].findLast((div) => div.textContent?.includes("fixture profile is gone"))!;
    const back = getComputedStyle(el).backgroundColor;
    const [a, b] = [over("black", back), over("black", back, getComputedStyle(words).color)].map(light).sort();
    const pink = (host: Element) => getComputedStyle(host).getPropertyValue("--color-error-soft");
    return {
      contrast: (b + 0.05) / (a + 0.05),
      button: pink(document.querySelector("button")!),
      message: pink(el),
    };
  });
  expect(contrast).toBeGreaterThan(4.5);
  expect(button).not.toBe(message);
});
