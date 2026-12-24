import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";

const { csp } = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")).app.security;

// The app serves its pages itself, so here the policy it ships travels as a header.
test("no page breaks the content security policy of the app", async ({ page }) => {
  await page.route((url) => url.pathname === "/", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, headers: { ...response.headers(), "content-security-policy": csp } });
  });
  await page.addInitScript(() => {
    localStorage.setItem("shardx.lang", "en");
    const seen: string[] = ((window as any).cspViolations = []);
    document.addEventListener("securitypolicyviolation", (e) => seen.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  await page.goto("/?e2e=proxy-ux");
  await expect(page.locator(".name-main").first()).toBeVisible();
  const nav = page.locator("aside nav button");
  for (let i = 0; i < await nav.count(); i++) {
    await nav.nth(i).click();
    await expect(page.locator("main h1, main h2").first()).toBeVisible();
  }
  expect(await page.evaluate(() => (window as any).cspViolations)).toEqual([]);
  // The small windows run on the same bundle.
  for (const panel of ["syncPanel=group", "helperPanel=profile"]) {
    await page.goto(`/?e2e=proxy-ux&window=${panel}#/?${panel}`);
    await expect(page.locator("#root > *").first()).toBeVisible();
    expect(await page.evaluate(() => (window as any).cspViolations)).toEqual([]);
  }
  // The policy is in force: an inline script is refused.
  await page.evaluate(() => {
    const s = document.createElement("script");
    s.textContent = "window.ran = true";
    document.head.append(s);
  });
  expect(await page.evaluate(() => [(window as any).ran, (window as any).cspViolations.length])).toEqual([undefined, 1]);
});
