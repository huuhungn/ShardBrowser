import { expect, test, type Page } from "@playwright/test";

async function gotoMocked(page: Page, path = "/") {
  await page.goto(path, { waitUntil: "domcontentloaded" });
}

test("startup loading, profile error, and retry are deterministic", async ({ page }) => {
  await gotoMocked(page, "/?e2e=profile-error-once&profilesDelay=400");

  await expect(page.getByRole("status").filter({ hasText: "Loading profiles" })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "Profiles could not be loaded" })).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).evaluate((button) => {
    (button as HTMLButtonElement).click();
    (button as HTMLButtonElement).click();
  });
  await expect(page.getByText("VN Automation 001 - No Proxy")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-e2e-max-profile-lists-in-flight", "1");
});

test("runtime startup error can retry into the app", async ({ page }) => {
  await gotoMocked(page, "/?e2e=runtime-error-once");

  await expect(page.getByRole("alert").filter({ hasText: "Setup failed" })).toBeVisible();
  await page.getByRole("button", { name: "Retry setup" }).evaluate((button) => {
    (button as HTMLButtonElement).click();
    (button as HTMLButtonElement).click();
  });
  await expect(page.getByRole("heading", { name: "Browsers" })).toBeVisible();
  await expect.poll(() => page.locator("html").getAttribute("data-e2e-runtime-checks")).toBe("2");
});

test("runtime install errors remain recoverable", async ({ page }) => {
  await gotoMocked(page, "/?e2e=runtime-install-error-once");

  await expect(page.getByRole("alert").filter({ hasText: "fixture runtime install failed" })).toBeVisible();
  await page.getByRole("button", { name: "Retry setup" }).click();
  await expect(page.getByRole("heading", { name: "Browsers" })).toBeVisible();
});

test("browsers search and responsive actions are keyboard reachable", async ({ page }) => {
  await gotoMocked(page);

  await expect(page.getByRole("heading", { name: "Browsers" })).toBeVisible();
  await page.keyboard.press("ControlOrMeta+K");
  await expect(page.getByRole("searchbox", { name: "Search Browsers" })).toBeFocused();
  await page.getByRole("searchbox", { name: "Search Browsers" }).fill("Beta");
  await expect(page.getByText("Beta Research")).toBeVisible();
  await expect(page.getByText("VN Automation 001 - No Proxy")).toBeHidden();
  await page.getByRole("searchbox", { name: "Search Browsers" }).fill("missing");
  await expect(page.getByRole("heading", { name: "No matching profiles" })).toBeVisible();
  await page.getByRole("button", { name: "Clear search" }).click();
  const profileName = "VN Automation 001 - No Proxy";
  await expect(page.getByRole("button", { name: `Start profile ${profileName}` })).toBeVisible();
  await expect(page.getByRole("button", { name: `Edit profile ${profileName}` })).toBeVisible();
  await expect(page.getByRole("button", { name: `More actions for profile ${profileName}` })).toBeVisible();
  await expect(page.getByRole("button", { name: `Unpin profile ${profileName}` })).toBeHidden();
  await expect(page.getByRole("checkbox", { name: "Select all profiles on this page" })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: `Select profile ${profileName}` })).toBeVisible();
  await expect(page.locator(`.cell-name[title="${profileName}"]`)).toBeVisible();

  await page.getByRole("button", { name: "More actions for profile Beta Research" }).click();
  await expect(page.getByRole("menuitem", { name: "Clone" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Copy CDP HTTP URL" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Copy DevTools inspect URL" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Delete" })).toBeVisible();
  await page.keyboard.press("Escape");
});

test("desktop-wide actions, theme, and launch errors remain visible", async ({ page }) => {
  await page.setViewportSize({ width: 1720, height: 1000 });
  await gotoMocked(page);

  const profileName = "VN Automation 001 - No Proxy";
  await expect(page.getByRole("button", { name: `Unpin profile ${profileName}` })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy CDP HTTP URL for Beta Research" })).toBeVisible();
  const profileNameText = page.locator(".cell-name .name-main", { hasText: profileName }).first();
  await expect(profileNameText).toBeVisible();
  await expect.poll(() => profileNameText.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
  await page.getByRole("tab", { name: "Light" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByRole("button", { name: `Start profile ${profileName}` }).click();
  await expect(page.locator(".launch-error-inline")).toContainText("fixture browser launch failed");
  await expect(page.locator(".toast-err")).toHaveAttribute("role", "alert");
});

test("a start that is still on its way can be cancelled", async ({ page }) => {
  await page.setViewportSize({ width: 1720, height: 1000 });
  await gotoMocked(page, "/?e2e=slow-launch");

  const profileName = "VN Automation 001 - No Proxy";
  const start = page.getByRole("button", { name: `Start profile ${profileName}` });
  await start.click();
  // Still starting: the same button now cancels instead of sitting disabled.
  await expect(start).toBeEnabled();
  await expect(start).toHaveText("Cancel");
  await start.click();

  await expect(page.locator(".toast-ok").last()).toContainText("Start cancelled");
  await expect(start).toHaveText("Start");
  // A cancel is a choice, not a failure: nothing is left on the row.
  await expect(page.locator(".launch-error-inline")).toHaveCount(0);
});

test("quitting while browsers run says why it was refused", async ({ page }) => {
  await gotoMocked(page);
  await expect(page.getByRole("button", { name: /^Start profile / }).first()).toBeVisible();
  await page.evaluate(() =>
    (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a: unknown) => Promise<unknown> } })
      .__TAURI_INTERNALS__.invoke("plugin:event|emit", {
        event: "launcher:exit-blocked",
        payload: { running_count: 2 },
      }),
  );
  await expect(page.locator(".toast-err").last()).toContainText("2 browsers");
});

test("legacy custom-font metadata survives an ordinary profile edit but stays hidden", async ({ page }) => {
  await gotoMocked(page);

  const profileName = "VN Automation 001 - No Proxy";
  await page.getByRole("button", { name: `Edit profile ${profileName}` }).click();
  await expect(page.getByText("Custom fonts", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Save changes" }).click();

  await expect.poll(async () => {
    const encoded = await page.locator("html").getAttribute("data-e2e-saved-custom-fonts");
    return encoded ? JSON.parse(encoded) : null;
  }).toEqual({
    mode: "append",
    dirs: ["C:\\Fixture\\Fonts"],
    names: ["Fixture Sans"],
    random_count: 1,
  });
});

test("invalid profile names are rejected before profile persistence", async ({ page }) => {
  await gotoMocked(page);

  await page.getByRole("button", { name: "New profile" }).click();
  await page.getByLabel("Profile name").fill("bad/name");
  await page.getByRole("button", { name: "Create profile" }).click();

  await expect(page.getByRole("alert").filter({ hasText: "Invalid profile name" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-e2e-profile-name-validations", "1");
  await expect(page.locator("html")).not.toHaveAttribute("data-e2e-profile-saves", /.+/);
});

test("empty profiles are distinct from search results", async ({ page }) => {
  await gotoMocked(page, "/?e2e=profiles-empty");

  await expect(page.getByRole("heading", { name: "No profiles yet" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No matching profiles" })).toHaveCount(0);
});

test("empty folders have a distinct state", async ({ page }) => {
  await gotoMocked(page, "/?e2e=folder-empty");

  await page.getByRole("button", { name: /Empty QA 0/ }).click();
  await expect(page.getByRole("heading", { name: "Folder is empty" })).toBeVisible();
});

test("proxies empty state is backend-free and sanitized", async ({ page }) => {
  await gotoMocked(page, "/?e2e=proxies-empty");

  await page.getByRole("button", { name: "Proxies" }).click();
  await expect(page.getByRole("heading", { name: "Proxies", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No proxies yet" })).toBeVisible();
});

test("proxy errors retry single-flight and search can be cleared", async ({ page }) => {
  await gotoMocked(page, "/?e2e=proxy-error-once&proxiesDelay=300");
  await expect(page.getByText("VN Automation 001 - No Proxy")).toBeVisible();

  await page.getByRole("button", { name: "Proxies" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Loading proxies" })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "Proxies could not be loaded" })).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).evaluate((button) => {
    (button as HTMLButtonElement).click();
    (button as HTMLButtonElement).click();
  });
  await expect(page.getByText("US Sanitize 1")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-e2e-max-proxy-lists-in-flight", "1");

  await page.keyboard.press("ControlOrMeta+K");
  const search = page.getByRole("searchbox", { name: "Search Proxies" });
  await search.fill("missing");
  await expect(page.getByRole("heading", { name: "No matching proxies" })).toBeVisible();
  await page.getByRole("button", { name: "Clear search" }).click();
  await expect(page.getByText("US Sanitize 1")).toBeVisible();
});

test("settings dirty state and MCP readiness render from fixture", async ({ page }) => {
  await gotoMocked(page);

  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByText("Startup entry not registered")).toBeVisible();
  await page.getByLabel("Start ShardX Launcher when I sign in").check();
  await expect(page.getByLabel("Start in the system tray")).toBeEnabled();
  await expect(page.getByText("MCP ready", { exact: true })).toBeVisible();
  await expect(page.getByLabel("MCP setup readiness")).toContainText("API reachable");
  // Claude Code is looked up when the card opens, so nothing waits on a click.
  await expect(page.getByRole("button", { name: "Refresh status" })).toBeVisible();
  const advanced = page.getByText("Other AI apps and MCP folder", { exact: true });
  await advanced.click();
  await expect(page.getByRole("button", { name: "Check Codex registration" })).toBeVisible();
  // The repair command Rust never emitted is gone, not merely disabled.
  await expect(page.getByRole("button", { name: "Copy Codex repair command" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Refresh status" })).toHaveCount(1);
  await page.getByLabel("Port").fill("40326");
  await expect(page.getByText("Unsaved changes")).toBeVisible();
  await expect(page.getByText("Restart required")).toBeVisible();
  await expect(page.getByRole("region", { name: "Settings save status" })).toHaveCSS("position", "sticky");
  await expect(page.getByRole("button", { name: /Save settings/ })).toBeEnabled();
});

test("Launcher network offers Direct or a saved proxy and saves the choice", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByRole("heading", { name: "Launcher network", level: 3 })).toBeVisible();
  const picker = page.getByRole("combobox", { name: "Connection" });
  await expect(picker).toContainText("Direct (no proxy)");
  await expect(page.getByText("Profiles keep their own proxy.")).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "was deleted" })).toHaveCount(0);

  await picker.click();
  await page.getByRole("option", { name: "US Sanitize 1 (203.0.113.10:1080)" }).click();
  await expect(picker).toContainText("US Sanitize 1");
  await expect(page.getByText("Unsaved changes")).toBeVisible();

  await page.getByRole("button", { name: /Save settings/ }).click();
  await expect(page.getByText("All changes saved")).toBeVisible();

  // The saved choice is what the page reads back when it is opened again.
  await page.getByRole("button", { name: "Browsers" }).click();
  await expect(page.getByRole("heading", { name: "Browsers" })).toBeVisible();
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByRole("combobox", { name: "Connection" })).toContainText("US Sanitize 1");
  await expect(page.getByText("All changes saved")).toBeVisible();
});

test("Launcher network says so when the chosen proxy no longer exists", async ({ page }) => {
  await gotoMocked(page, "/?e2e=launcher-proxy-gone");
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByRole("combobox", { name: "Connection" })).toContainText("Deleted proxy");
  await expect(page.getByRole("alert").filter({ hasText: "requests (updates, downloads) are blocked" })).toBeVisible();
});

test("Launcher network keeps the saved choice visible when the proxy list fails to load", async ({ page }) => {
  await gotoMocked(page, "/?e2e=launcher-proxy-list-error");
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByText("fixture proxy list failed").first()).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Connection" })).toContainText("Saved proxy (list unavailable)");
  // A failed load is not a deleted proxy.
  await expect(page.getByRole("alert").filter({ hasText: "are blocked" })).toHaveCount(0);
});

test("choosing a language translates what has been moved into locales", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  // The picker carries the language's own name, so someone who cannot read the
  // current interface language can still find their own.
  const picker = page.getByRole("combobox", { name: "Language" });
  await expect(picker).toBeVisible();
  await expect(picker).toContainText("English");

  await picker.click();
  await page.getByRole("option", { name: "Tiếng Việt" }).click();

  // The card's own title comes from locales/, so it flips immediately.
  await expect(
    page.getByRole("heading", { name: "Ngôn ngữ", level: 3 }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Language", level: 3 }),
  ).toHaveCount(0);

  // The choice has to survive a reload, or it is a toggle rather than a setting.
  await page.reload();
  // And the sidebar came with it: the button that said "Settings" on the way in
  // is "Cài đặt" on the way back, which is the whole point of the setting.
  await page.getByRole("button", { name: "Cài đặt" }).click();
  await expect(
    page.getByRole("heading", { name: "Ngôn ngữ", level: 3 }),
  ).toBeVisible();

  // The whole Settings screen moved into locales/, so its other cards follow.
  await expect(
    page.getByRole("heading", { name: "Mạng của Launcher", level: 3 }),
  ).toBeVisible();

  // Emphasis is carried inside the translated string rather than by the JSX
  // around it, so the bold word has to survive the trip through locales/.
  const apiHelp = page.getByText(/API HTTP cục bộ cho kịch bản/);
  await expect(apiHelp.locator("strong")).toHaveText("127.0.0.1");
  await expect(apiHelp).not.toContainText("*");

  // This row used to be the example of a screen still holding its English; it
  // has since moved into locales/ with the rest, so Vietnamese is what a
  // Vietnamese reader gets.
  await expect(page.getByLabel("Mở ShardX Launcher khi tôi đăng nhập")).toBeVisible();

  // A key with no translation must never surface as its own name to someone
  // using the app — no raw "settings.foo.bar" anywhere on the screen.
  await expect(page.getByText(/settings\.[a-z]+\./)).toHaveCount(0);
});

test("the profile row menu opens in Vietnamese", async ({ page }) => {
  // These three entries were hardcoded English long after the rest of the row
  // moved into locales/, because the scan that guards labels could not see a
  // string ending in "…". The menu is built on click, so only opening it proves
  // the keys are wired — reading the locale file proves nothing.
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  const picker = page.getByRole("combobox", { name: "Language" });
  await picker.click();
  await page.getByRole("option", { name: "Tiếng Việt" }).click();

  await page.getByRole("button", { name: "Trình duyệt" }).click();
  const row = page.getByText("VN Automation 001 - No Proxy");
  await expect(row).toBeVisible();

  await page.getByRole("button", { name: /Thêm thao tác cho hồ sơ/ }).first().click();

  const menu = page.getByRole("menuitem", { name: "Chuyển vào thư mục…", exact: true });
  await expect(menu).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Sao lưu (đã mã hoá)…", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Khôi phục từ bản sao lưu…", exact: true })).toBeVisible();

  // And nothing beside them is still English.
  await expect(page.getByText("Move to folder…")).toHaveCount(0);
  await expect(page.getByText("Back up (encrypted)…")).toHaveCount(0);
  await expect(page.getByText("Restore from backup…")).toHaveCount(0);
});

test("lighter browser windows start off and the choice survives saving and reopening", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByRole("heading", { name: "Lighter browser windows", level: 3 })).toBeVisible();
  const toggle = page.getByLabel("Use lighter browser windows");
  await expect(toggle).not.toBeChecked();

  await toggle.check();
  await expect(page.getByText("Unsaved changes")).toBeVisible();
  await page.getByRole("button", { name: /Save settings/ }).click();
  await expect(page.getByText("All changes saved")).toBeVisible();

  await page.getByRole("button", { name: "Browsers" }).click();
  await expect(page.getByRole("heading", { name: "Browsers" })).toBeVisible();
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByLabel("Use lighter browser windows")).toBeChecked();
  await expect(page.getByText("All changes saved")).toBeVisible();
});

test("startup setting registers the Launcher while MCP stays client-spawned", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  await page.getByLabel("Start ShardX Launcher when I sign in").check();
  await page.getByRole("button", { name: /Save settings/ }).click();

  await expect(page.getByText("Startup entry registered")).toBeVisible();
  await expect(page.getByText(/starts the MCP server itself/)).toBeVisible();
  await expect(page.getByText("All changes saved")).toBeVisible();
});

test("the sign-in startup choice survives a save and a reload", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByLabel("Start ShardX Launcher when I sign in").check();
  await page.getByLabel("Start in the system tray").uncheck();
  await page.getByRole("button", { name: /Save settings/ }).click();
  await expect(page.getByText("Startup entry registered", { exact: true })).toBeVisible();

  // What the page reads back after a restart is what the backend kept.
  await page.reload();
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByLabel("Start ShardX Launcher when I sign in")).toBeChecked();
  await expect(page.getByLabel("Start in the system tray")).not.toBeChecked();
  await expect(page.getByText("Startup entry registered", { exact: true })).toBeVisible();
  await expect(page.getByText("All changes saved")).toBeVisible();
});

test("saving an unrelated setting leaves the sign-in startup entry alone", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByLabel("Start ShardX Launcher when I sign in").check();
  await page.getByRole("button", { name: /Save settings/ }).click();
  await expect(page.getByText("Startup entry registered", { exact: true })).toBeVisible();

  await page.getByLabel("Port").fill("40326");
  await page.getByRole("button", { name: /Save settings/ }).click();
  await expect(page.getByText("All changes saved")).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByLabel("Start ShardX Launcher when I sign in")).toBeChecked();
  await expect(page.getByLabel("Port")).toHaveValue("40326");
});

test("the Automation API port refuses a value the backend would reject", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  const port = page.getByLabel("Port");
  const save = page.getByRole("button", { name: /Save settings/ });

  // Emptying the box to type a new number must not snap back to the default.
  await port.fill("");
  await expect(port).toHaveValue("");
  await expect(page.getByText("Enter a port from 1 to 65535.")).toBeVisible();
  await expect(save).toBeDisabled();

  await port.fill("70000");
  await expect(page.getByText("Enter a port from 1 to 65535.")).toBeVisible();
  await expect(save).toBeDisabled();

  await port.fill("40326");
  await expect(page.getByText("Enter a port from 1 to 65535.")).toHaveCount(0);
  await expect(save).toBeEnabled();
});

test("a saved port change keeps saying the app must restart", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByLabel("Port").fill("40326");
  await page.getByRole("button", { name: /Save settings/ }).click();

  await expect(page.getByText("All changes saved")).toBeVisible();
  // The listener still holds the old port, so saving does not clear the notice.
  await expect(page.getByText("Restart required for Automation API changes")).toBeVisible();
});

test("a startup entry the system disabled is explained, not shown as a fresh install", async ({ page }) => {
  await gotoMocked(page, "/?e2e=startup-disabled-by-os");
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByText("Startup entry not registered")).toBeVisible();
  await expect(page.getByText(/the system has the entry disabled or missing/)).toBeVisible();
  await expect(page.getByText(/Enable this option and save settings/)).toHaveCount(0);

  // Toggling the switch off and on cannot fix it (the form ends up clean and
  // Save stays disabled), so the card offers the one action that does.
  await expect(page.getByRole("button", { name: "Save settings" })).toBeDisabled();
  await page.getByRole("button", { name: "Re-register" }).click();
  await expect(page.getByText("Startup entry registered", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Re-register" })).toHaveCount(0);
});

test("a startup change made behind the page is adopted and survives an unrelated save", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  const login = page.getByLabel("Start ShardX Launcher when I sign in");
  await expect(login).not.toBeChecked();

  // The REST API switched sign-in startup on and the tray option off.
  await page.evaluate(async () => {
    const internals = (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> } }).__TAURI_INTERNALS__;
    await internals.invoke("e2e_settings_patch", { launch_at_login: true, start_minimized: false });
    await internals.invoke("plugin:event|emit", { event: "store-changed", payload: "settings" });
  });
  await expect(login).toBeChecked();
  await expect(page.getByLabel("Start in the system tray")).not.toBeChecked();

  // An unrelated save must not put the old values back.
  await page.getByLabel("Enable Shard Helper").click();
  await page.getByRole("button", { name: "Save settings" }).click();
  await expect(page.getByText("All changes saved")).toBeVisible();
  await page.reload();
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByLabel("Start ShardX Launcher when I sign in")).toBeChecked();
  await expect(page.getByLabel("Start in the system tray")).not.toBeChecked();
});

test("a field being edited keeps its value when the file changes behind the page", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByLabel("Enable Shard Helper").click();
  await page.evaluate(async () => {
    const internals = (window as unknown as { __TAURI_INTERNALS__: { invoke: (c: string, a?: unknown) => Promise<unknown> } }).__TAURI_INTERNALS__;
    await internals.invoke("e2e_settings_patch", { launch_at_login: true });
    await internals.invoke("plugin:event|emit", { event: "store-changed", payload: "settings" });
  });
  await expect(page.getByLabel("Start ShardX Launcher when I sign in")).toBeChecked();
  await expect(page.getByLabel("Enable Shard Helper")).not.toBeChecked();
  await expect(page.getByRole("button", { name: "Save settings" })).toBeEnabled();
});

test("the section nav jumps to a card, marks it, and opens Advanced on demand", async ({ page }) => {
  // Reduced motion makes the jump instant, so positions can be measured right away.
  await page.emulateMedia({ reducedMotion: "reduce" });
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  const nav = page.getByRole("navigation", { name: "Settings sections" });
  await expect(nav).toBeVisible();
  await expect(nav.getByRole("button")).toHaveCount(8);
  await expect(nav.getByRole("button", { name: "Startup" })).toHaveAttribute("aria-current", "location");

  await nav.getByRole("button", { name: "Automation API" }).click();
  const api = page.locator("#settings-api");
  await expect(api).toBeInViewport();
  await expect(nav.getByRole("button", { name: "Automation API" })).toHaveAttribute("aria-current", "location");
  await expect(page.locator("#settings-api-title")).toBeFocused();
  // The sticky nav stays put while the page scrolls, and does not hide the card it jumped to.
  await expect(nav).toBeInViewport();
  const navBox = (await nav.boundingBox())!;
  const cardBox = (await api.boundingBox())!;
  expect(cardBox.y).toBeGreaterThanOrEqual(navBox.y + navBox.height - 1);

  // Rarely used cards sit behind Advanced until asked for.
  await expect(page.getByRole("heading", { name: "Proxy geo checker", level: 3 })).toBeHidden();
  await nav.getByRole("button", { name: "Advanced" }).click();
  await expect(page.getByRole("heading", { name: "Proxy geo checker", level: 3 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Extra launch arguments", level: 3 })).toBeVisible();
});

test("the section nav binds one scroll listener however often the page re-renders", async ({ page }) => {
  await page.addInitScript(() => {
    const w = window as unknown as { __scrollBinds: number };
    w.__scrollBinds = 0;
    const add = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (type: string, ...rest: [EventListenerOrEventListenerObject, ...unknown[]]) {
      if (type === "scroll" && (this as Element).tagName === "MAIN") w.__scrollBinds += 1;
      return add.call(this, type, ...(rest as [EventListenerOrEventListenerObject]));
    } as typeof add;
  });
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByRole("navigation", { name: "Settings sections" })).toBeVisible();
  const binds = () => page.evaluate(() => (window as unknown as { __scrollBinds: number }).__scrollBinds);
  const first = await binds();
  // Every keystroke and toggle re-renders the page.
  await page.getByLabel("Enable Shard Helper").click();
  await page.getByLabel("Enable Shard Helper").click();
  await page.getByLabel("Port").fill("40326");
  expect(await binds()).toBe(first);
});

test("the nav item and the card it opens use the same name", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  const nav = page.getByRole("navigation", { name: "Settings sections" });
  await expect(nav.getByRole("button", { name: "Profiles" })).toHaveCount(0);
  await nav.getByRole("button", { name: "Tags", exact: true }).click();
  await expect(page.locator("#settings-tags-title")).toHaveText("Tags");
  await expect(page.locator("#settings-tags-title")).toBeFocused();
});

test("a status read that fails is announced as an alert, not only shown", async ({ page }) => {
  await gotoMocked(page, "/?e2e=status-errors");
  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.locator("#settings-startup p[role=alert]")).toHaveCount(1);
  await expect(page.locator("#settings-mcp p[role=alert]")).toHaveCount(1);
});

test("the save bar sits below the last card instead of covering it", async ({ page }) => {
  await page.setViewportSize({ width: 1296, height: 700 });
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Advanced" }).click();
  await page.getByText("Extra launch arguments", { exact: true }).scrollIntoViewIfNeeded();
  const textarea = page.getByPlaceholder(/disable-background-timer-throttling/);
  await textarea.scrollIntoViewIfNeeded();
  await page.locator("main").evaluate((el) => { el.scrollTop = el.scrollHeight; });
  const bar = (await page.getByRole("region", { name: "Settings save status" }).boundingBox())!;
  const last = (await textarea.boundingBox())!;
  expect(last.y + last.height).toBeLessThanOrEqual(bar.y);
});

test("a control focused by keyboard is not hidden behind the sticky nav or save bar", async ({ page }) => {
  await page.setViewportSize({ width: 1296, height: 600 });
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Advanced" }).click();
  const textarea = page.getByPlaceholder(/disable-background-timer-throttling/);
  await textarea.focus();
  const box = (await textarea.boundingBox())!;
  const bar = (await page.getByRole("region", { name: "Settings save status" }).boundingBox())!;
  expect(box.y + box.height).toBeLessThanOrEqual(bar.y);
  await page.getByLabel("Start ShardX Launcher when I sign in").focus();
  const nav = (await page.getByRole("navigation", { name: "Settings sections" }).boundingBox())!;
  const sw = (await page.getByLabel("Start ShardX Launcher when I sign in").boundingBox())!;
  expect(sw.y).toBeGreaterThanOrEqual(nav.y + nav.height - 1);
});

test("the sidebar MCP shortcut still lands on the card when the page fills in late", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await gotoMocked(page, "/?e2e=slow-loads");
  await page.getByRole("button", { name: "Set up MCP" }).click();
  // The status reads answer after 600 ms and the cards above grow.
  await expect(page.locator("#settings-mcp").getByText("MCP ready", { exact: true })).toBeVisible();
  await expect(page.getByText("Claude Code has a matching shardbrowser MCP entry", { exact: false })).toBeVisible();
  await page.waitForTimeout(400);
  const heading = page.locator("#settings-mcp-title");
  const landed = (await heading.boundingBox())!.y;
  // The same card reached with the nav, once everything is loaded, is the reference.
  await page.getByRole("navigation", { name: "Settings sections" }).getByRole("button", { name: "MCP", exact: true }).click();
  await page.waitForTimeout(200);
  const reference = (await heading.boundingBox())!.y;
  expect(Math.abs(landed - reference)).toBeLessThanOrEqual(4);
});

test("the MCP shortcut jumps again after the page has loaded, not only at mount", async ({ page }) => {
  // One jump at mount, one more when the loads settle.
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.addInitScript(() => {
    const w = window as unknown as { __mcpJumps: number };
    w.__mcpJumps = 0;
    const orig = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = function (this: Element, ...args: []) {
      if (this.id === "settings-mcp") w.__mcpJumps += 1;
      return orig.apply(this, args);
    };
  });
  await gotoMocked(page, "/?e2e=slow-loads");
  await page.getByRole("button", { name: "Set up MCP" }).click();
  await expect(page.locator("#settings-mcp").getByText("MCP ready", { exact: true })).toBeVisible();
  await expect(page.getByText("Claude Code has a matching shardbrowser MCP entry", { exact: false })).toBeVisible();
  await expect.poll(() => page.evaluate(() => (window as unknown as { __mcpJumps: number }).__mcpJumps)).toBe(2);
});

test("a card header chip reports its state, and the sidebar MCP shortcut lands on the MCP card", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Set up MCP" }).click();
  await expect(page.getByRole("heading", { name: "Settings", exact: true, level: 1 })).toBeVisible();
  await expect(page.locator("#settings-mcp")).toBeInViewport();
  await expect(page.locator("#settings-mcp").getByText("MCP ready", { exact: true })).toBeVisible();
  await expect(page.locator("#settings-startup").getByText("Startup entry not registered")).toBeVisible();
  await expect(page.locator("#settings-api").getByText("On", { exact: true })).toBeVisible();
  // The sidebar no longer carries a second download path.
  await expect(page.getByRole("button", { name: "Download MCP", exact: true })).toHaveCount(0);
});

test("Settings: sticky nav and controls keep a visible keyboard focus", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();
  const chip = page.getByRole("navigation", { name: "Settings sections" }).getByRole("button", { name: "Network" });
  await chip.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#settings-network-title")).toBeFocused();
  await chip.focus();
  const outline = await chip.evaluate((el) => getComputedStyle(el).outlineStyle);
  expect(outline).not.toBe("none");
});

test("a Codex entry that needs repair copies remove-then-add with no token", async ({ page }) => {
  await gotoMocked(page, "/?e2e=codex-needs-repair");

  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();
  await page.getByRole("button", { name: "Check Codex registration" }).click();
  // The old repair button stays gone; the add command replaces it.
  await expect(page.getByRole("button", { name: "Copy Codex repair command" })).toHaveCount(0);
  await expect(page.getByText("needs repair", { exact: false })).toBeVisible();
  await expect(page.getByText("no config is changed automatically")).toBeVisible();
  await page.getByRole("button", { name: "Copy Codex add command" }).click();

  const readClip = () => page.evaluate(() => document.documentElement.dataset.e2eClipboard ?? "");
  await expect.poll(readClip).toContain("codex mcp add shardbrowser --env SHARDX_API=http://127.0.0.1:40325");
  const copied = await readClip();
  expect(copied).toContain('-- "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe"');
  expect(copied.indexOf("codex mcp remove shardbrowser")).toBeLessThan(copied.indexOf("codex mcp add"));
  expect(copied).not.toContain("SHARDX_TOKEN");
});

test("an installed, current MCP server hides the download controls", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByLabel("MCP setup readiness")).toContainText("v0.1.29, matches this Launcher");
  await expect(page.getByRole("button", { name: "Download MCP server" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Use existing MCP folder" })).toHaveCount(0);
  await expect(page.getByText(/Download the MCP server so an AI client/)).toHaveCount(0);
  // Changing the folder is still possible, one click away.
  await expect(page.getByRole("button", { name: "Use another folder" })).toBeHidden();
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();
  await expect(page.getByRole("button", { name: "Use another folder" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download again" })).toBeVisible();
});

test("with no MCP server the card leads with the download", async ({ page }) => {
  await gotoMocked(page, "/?e2e=mcp-not-downloaded");
  await page.getByRole("button", { name: "Settings" }).click();

  const card = page.locator("#settings-mcp");
  await expect(card.getByRole("button", { name: "Download MCP server" })).toBeVisible();
  await expect(card.getByRole("button", { name: "Use existing MCP folder" })).toBeVisible();
  await expect(card.getByRole("button", { name: "Copy Claude Code add command" })).toHaveCount(0);
  await expect(card.getByText("Other AI apps and MCP folder", { exact: true })).toHaveCount(0);
  await expect(card.getByText(/Download the MCP server so an AI client/)).toBeVisible();
});

test("an update that replaced edited files says where they were saved", async ({ page }) => {
  await gotoMocked(page, "/?e2e=mcp-download-backup");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();
  await page.getByRole("button", { name: "Download again" }).click();

  await expect(page.getByText(/Files that differed from the release were saved in .*\.shardx-backup-/)).toBeVisible();
});

test("an outdated MCP server offers the update as the primary action", async ({ page }) => {
  await gotoMocked(page, "/?e2e=mcp-outdated");
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByRole("button", { name: "Update MCP server to v0.1.29" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Download MCP server" })).toHaveCount(0);
});

test("a client that is not installed folds into one line", async ({ page }) => {
  await gotoMocked(page, "/?e2e=codex-absent");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();

  await expect(page.getByText("Not installed on this computer: Codex")).toBeVisible();
  await expect(page.getByRole("button", { name: "Check Codex registration" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Copy Codex add command" })).toHaveCount(0);
  // Hermes is installed in this fixture and keeps its row.
  await expect(page.getByRole("button", { name: "Check Hermes registration" })).toBeVisible();
});

test("a client installed after Settings opened can be looked up again in place", async ({ page }) => {
  await gotoMocked(page, "/?e2e=codex-absent");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();
  await expect(page.getByText("Not installed on this computer: Codex")).toBeVisible();

  const before = await page.evaluate(() => Number(document.documentElement.dataset.e2eCodexStatus ?? 0));
  await page.getByRole("button", { name: "Check again" }).click();
  await expect.poll(() => page.evaluate(() => Number(document.documentElement.dataset.e2eCodexStatus ?? 0))).toBe(before + 1);
});

test("an unreadable MCP status never offers a second download", async ({ page }) => {
  await gotoMocked(page, "/?e2e=status-errors");
  await page.getByRole("button", { name: "Settings" }).click();

  const card = page.locator("#settings-mcp");
  await expect(card.locator("p[role=alert]")).toHaveCount(1);
  await expect(card.getByRole("button", { name: "Download MCP server" })).toHaveCount(0);
  await expect(card.getByRole("button", { name: "Refresh status" })).toBeVisible();
});

test("Other AI apps stay collapsed until opened", async ({ page }) => {
  await gotoMocked(page, "/?e2e=hermes-registered");

  await page.getByRole("button", { name: "Settings" }).click();
  await expect(page.getByRole("button", { name: "Refresh status" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Check Codex registration" })).toBeHidden();

  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();
  await expect(page.getByRole("button", { name: "Check Codex registration" })).toBeVisible();
});

test("Advanced inspects Hermes registration on demand", async ({ page }) => {
  await gotoMocked(page, "/?e2e=hermes-not-registered");

  await page.getByRole("button", { name: "Settings" }).click();
  // Hermes sits under Advanced now; opening it looks the client up.
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();

  await expect(page.getByText("Hermes has no shardbrowser MCP entry yet.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy Hermes add command" })).toHaveCount(1);
});

test("Claude Code registration is checked when Settings opens, with no click", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByText("Claude Code has a matching shardbrowser MCP entry.")).toBeVisible();
  await expect(page.getByText("Not checked yet")).toHaveCount(0);
  await expect(page.locator("html")).toHaveAttribute("data-e2e-claude-status", "1");
});

test("the Claude Code add command copies with user scope and no token", async ({ page }) => {
  await gotoMocked(page, "/?e2e=claude-not-registered");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Copy Claude Code add command" }).click();

  const readClip = () => page.evaluate(() => document.documentElement.dataset.e2eClipboard ?? "");
  await expect.poll(readClip).toContain("claude mcp add -s user shardbrowser");
  const copied = await readClip();
  // No token is ever copyable; loopback + the HKCU fallback cover auth.
  expect(copied).not.toContain("SHARDX_TOKEN");
  // Nothing to remove when the entry does not exist yet.
  expect(copied).not.toContain("remove");
});

test("the Claude Code repair command removes the old-scope entry before adding to user", async ({ page }) => {
  await gotoMocked(page, "/?e2e=claude-needs-repair");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Copy Claude Code add command" }).click();

  const readClip = () => page.evaluate(() => document.documentElement.dataset.e2eClipboard ?? "");
  await expect.poll(readClip).toContain("claude mcp add -s user shardbrowser");
  const copied = await readClip();
  expect(copied).toContain("claude mcp remove shardbrowser -s local");
  expect(copied.indexOf("claude mcp remove")).toBeLessThan(copied.indexOf("claude mcp add"));
  expect(copied).not.toContain("SHARDX_TOKEN");
});

test("an outdated MCP folder says which version is installed and which the Launcher wants", async ({ page }) => {
  await gotoMocked(page, "/?e2e=mcp-outdated");
  await page.getByRole("button", { name: "Settings" }).click();

  await expect(page.getByText("Installed MCP is v0.1.28; this Launcher is v0.1.29.")).toBeVisible();
  await expect(page.getByLabel("MCP setup readiness")).toContainText("Installed v0.1.28; Launcher is v0.1.29");
  // The backend's own English sentence is not what the card shows.
  await expect(page.getByText(/download\/repair/)).toHaveCount(0);
});

test("the MCP card is fully Vietnamese in Vietnamese", async ({ page }) => {
  await gotoMocked(page, "/?e2e=mcp-outdated");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("combobox", { name: "Language" }).click();
  await page.getByRole("option", { name: "Tiếng Việt" }).click();

  await expect(page.getByText("MCP đã cài là v0.1.28, còn Launcher là v0.1.29.")).toBeVisible();
  await expect(page.getByLabel("Mức sẵn sàng cài đặt MCP")).toContainText("Máy chủ MCP");
  await expect(page.getByLabel("Mức sẵn sàng cài đặt MCP")).toContainText("Đã cài v0.1.28; Launcher là v0.1.29");
  await expect(page.getByText("Claude Code đã có mục MCP shardbrowser khớp.")).toBeVisible();
  await expect(page.getByText(/download\/repair|Not checked|Claude Code has a matching/)).toHaveCount(0);
});

test("Hermes problems are listed in Vietnamese in Vietnamese", async ({ page }) => {
  await gotoMocked(page, "/?e2e=hermes-not-registered");
  await page.getByRole("button", { name: "Settings" }).click();
  await page.getByRole("combobox", { name: "Language" }).click();
  await page.getByRole("option", { name: "Tiếng Việt" }).click();
  // Hermes sits under Advanced; its label reads "Ứng dụng AI khác và thư mục MCP" in Vietnamese.
  await page.getByText("Ứng dụng AI khác và thư mục MCP", { exact: true }).click();

  await expect(page.getByText("Hermes chưa có mục MCP shardbrowser.")).toBeVisible();
  await expect(page.getByText(/shardbrowser chưa được đăng ký với Hermes\. Hãy dùng/)).toBeVisible();
  await expect(page.getByText(/Use Copy Hermes|is not registered with Hermes/)).toHaveCount(0);
});

test("pages without search do not expose a fake shortcut", async ({ page }) => {
  await gotoMocked(page);

  for (const [navName, heading] of [["Settings", "Settings"], ["Fingerprints", "Fingerprint Library"], ["ProxyShard", "ProxyShard"]]) {
    await page.getByRole("button", { name: navName }).click();
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    await expect(page.getByRole("searchbox")).toHaveCount(0);
  }
});

test("macOS uses Cmd+K and Escape clears then blurs search", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "userAgent", {
      configurable: true,
      get: () => "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/125 Safari/537.36",
    });
  });
  await gotoMocked(page);

  await expect(page.getByText("⌘K", { exact: true })).toBeVisible();
  await page.keyboard.press("Meta+K");
  const search = page.getByRole("searchbox", { name: "Search Browsers" });
  await expect(search).toBeFocused();
  await search.fill("Beta");
  await search.press("Escape");
  await expect(search).toHaveValue("");
  await search.press("Escape");
  await expect(search).not.toBeFocused();
});

test("CSSelect supports Arrow, Enter, Space, and Escape without saving", async ({ page }) => {
  await gotoMocked(page);

  await page.getByRole("button", { name: "New profile" }).click();
  const proxySelect = page.locator("label").filter({ has: page.getByText("Proxy", { exact: true }) }).getByRole("combobox").first();
  await proxySelect.focus();
  await proxySelect.press("ArrowDown");
  await expect(proxySelect).toHaveAttribute("aria-expanded", "true");
  await proxySelect.press("ArrowDown");
  await proxySelect.press("Enter");
  await expect(proxySelect).toContainText("US Sanitize 1");
  await proxySelect.press("Space");
  await expect(proxySelect).toHaveAttribute("aria-expanded", "true");
  await proxySelect.press("Escape");
  await expect(proxySelect).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByText("Custom fonts", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Cancel" }).click();
});

test("updater requires consent, reports progress, and requests restart", async ({ page }) => {
  await gotoMocked(page, "/?updateDownloadStepDelay=500");

  await expect(page.getByText("Update available → v0.1.29")).toBeVisible();
  const trigger = page.getByRole("button", { name: /ShardX Launcher v0.1.29/ });
  await trigger.focus();
  await trigger.click();
  await expect(page.getByRole("dialog", { name: "ShardX Launcher update" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "ShardX Launcher update" })).toBeHidden();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await page.getByRole("button", { name: "Download update" }).click();
  await expect(page.getByRole("progressbar", { name: "Download Launcher update" })).toBeVisible();
  await expect(page.getByText("Signature verified — ready to install")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-e2e-update-downloads", "1");
  await page.getByRole("button", { name: "Install and restart" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-e2e-update-installs", "1");
  await expect(page.locator("html")).toHaveAttribute("data-e2e-restart-requests", "1");
});

test("updater surfaces invalid signatures inline", async ({ page }) => {
  await gotoMocked(page, "/?update=invalid-signature");

  await page.getByRole("button", { name: /ShardX Launcher v0.1.29/ }).click();
  await page.getByRole("button", { name: "Download update" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Update could not be completed" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("signature verification failed");
});

test("updater surfaces offline checks inline", async ({ page }) => {
  await gotoMocked(page, "/?update=check-error");

  await expect(page.getByText("update check needs attention")).toBeVisible();
  await page.getByRole("button", { name: /ShardX Launcher v/ }).click();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
});

test("updater distinguishes checking and up-to-date states", async ({ page }) => {
  await gotoMocked(page, "/?update=none&updateHold=1");

  await expect(page.locator("html")).toHaveAttribute("data-e2e-update-check-pending", "true");
  await expect(page.getByText("checking for updates…")).toBeVisible();
  await page.evaluate(() => (window as Window & { __resolveUpdateCheck?: () => void }).__resolveUpdateCheck?.());
  await expect(page.getByText("up to date", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /ShardX Launcher v0.1.29/ }).click();
  await expect(page.getByText("Launcher is up to date")).toBeVisible();
  await expect(page.getByRole("button", { name: "Check again" })).toBeVisible();
});

test("a running profile can raise its verification tab, and says so when it cannot", async ({ page }) => {
  await gotoMocked(page);

  // profile-beta is the fixture's running profile; the action is meaningless
  // for a stopped one, so the menu must gate it rather than fail at click time.
  await page.getByRole("button", { name: "More actions for profile Beta Research" }).click();
  const raise = page.getByRole("menuitem", { name: "Bring verification tab to front" });
  await expect(raise).toBeEnabled();
  await raise.click();
  await expect(page.getByText("Verification tab brought to front")).toBeVisible();
});

test("a failed verification raise reports the reason instead of going quiet", async ({ page }) => {
  await gotoMocked(page, "/?e2e=verification-activate-fails");

  await page.getByRole("button", { name: "More actions for profile Beta Research" }).click();
  await page.getByRole("menuitem", { name: "Bring verification tab to front" }).click();

  // Silence here would leave the operator staring at an unchanged window.
  await expect(page.getByText(/Could not bring verification tab to front/)).toBeVisible();
  await expect(page.getByText(/No active page to raise/)).toBeVisible();
});

test("an existing MCP folder can be adopted without downloading a second copy", async ({ page }) => {
  await gotoMocked(page);
  await page.getByRole("button", { name: "Settings" }).click();

  const currentFolder = page.locator("code", { hasText: "Example\\ShardX-MCP" });
  await expect(currentFolder).toHaveText("C:\\Users\\Example\\ShardX-MCP");
  await page.getByText("Other AI apps and MCP folder", { exact: true }).click();
  await page.getByRole("button", { name: "Use another folder" }).click();

  // Adoption is only real if the reported path actually moves.
  await expect(page.locator("code", { hasText: "Existing-MCP" }))
    .toHaveText("C:\\Users\\Example\\Existing-MCP");
  await expect(page.getByText(/Using MCP server at/)).toBeVisible();
});

test("the search shortcut hint stays on one line", async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 900 });
  await gotoMocked(page);

  // The hint sits in a narrow slot beside the input. With an ordinary space it
  // wrapped to two lines and rendered as a squashed column, so measure every
  // hint on the page against its own line height rather than trusting the first.
  const wrapped = await page.evaluate(() =>
    [...document.querySelectorAll("span")]
      .filter((s) => /Ctrl|⌘/.test(s.textContent || ""))
      .map((s) => {
        const r = s.getBoundingClientRect();
        const lh = parseFloat(getComputedStyle(s).lineHeight) || 21;
        return { text: s.textContent, height: Math.round(r.height), lineHeight: lh };
      })
      .filter((h) => h.height > h.lineHeight * 1.4));
  expect(wrapped).toEqual([]);
});

test("tags reach the rows, the search and the filter, and survive rename, delete with undo and a reload", async ({ page }) => {
  await gotoMocked(page);
  const alpha = "VN Automation 001 - No Proxy";
  const alphaRow = page.locator(".cell-name", { has: page.getByText(alpha) });
  const betaRow = page.locator(".cell-name", { has: page.getByText("Beta Research") });

  // Beta runs in the fixture, so the bulk tag skips it and says so.
  await page.getByRole("checkbox", { name: `Select profile ${alpha}` }).check();
  await page.getByRole("checkbox", { name: "Select profile Beta Research" }).check();
  await page.getByRole("button", { name: "Tag", exact: true }).click();
  await page.getByRole("textbox", { name: "New tag" }).fill("  Client   A ");
  await page.getByRole("textbox", { name: "New tag" }).press("Enter");
  await expect(page.getByText("Skipped 1 running profiles; stop them to change their tags.")).toBeVisible();
  await expect(alphaRow.getByTestId("row-tags")).toHaveText("Client A");
  await expect(betaRow.getByTestId("row-tags")).toHaveCount(0);

  await page.getByRole("searchbox", { name: "Search Browsers" }).fill("client");
  await expect(page.getByText(alpha)).toBeVisible();
  await expect(page.getByText("Beta Research")).toHaveCount(0);
  await page.getByRole("searchbox", { name: "Search Browsers" }).fill("");

  await page.getByRole("button", { name: "Filters" }).click();
  await page.getByRole("combobox", { name: "Tag", exact: true }).click();
  await page.getByRole("option", { name: "Client A" }).click();
  await expect(page.getByText(alpha)).toBeVisible();
  await expect(page.getByText("Beta Research")).toHaveCount(0);
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByText("Beta Research")).toBeVisible();

  await page.reload();
  // Go back to the profile list after the reload; the tags are what matters here.
  await page.getByRole("button", { name: "Browsers" }).click();
  await expect(alphaRow.getByTestId("row-tags")).toHaveText("Client A");

  await page.getByRole("button", { name: "Settings" }).click();
  const rows = page.getByTestId("tag-row");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Profiles: 1");
  await rows.first().getByRole("button", { name: "Rename Client A" }).click();
  await page.getByRole("textbox", { name: "Rename" }).fill("Client B");
  await page.getByRole("textbox", { name: "Rename" }).press("Enter");
  await expect(rows.first()).toContainText("Client B");
  await expect(page.getByText("Client A")).toHaveCount(0);

  await rows.first().getByRole("button", { name: "Delete Client B" }).click();
  await expect(rows).toHaveCount(0);
  await page.getByRole("status").filter({ hasText: "“Client B” was deleted." }).getByRole("button", { name: "Undo" }).click();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Profiles: 1");

  await page.getByRole("button", { name: "Browsers" }).click();
  await expect(alphaRow.getByTestId("row-tags")).toHaveText("Client B");

  // A name typed but not yet entered is saved with the rest.
  await page.getByRole("button", { name: `More actions for profile ${alpha}` }).click();
  await page.getByRole("menuitem", { name: "Edit tags" }).click();
  await page.getByRole("textbox", { name: "Add a tag" }).fill("Typed");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(alphaRow.getByTestId("row-tags")).toHaveText("Client BTyped");
});

// tauri.conf.json sets minWidth 1024. Each case once pushed buttons off screen
// or squeezed the folder tabs under them.
for (const [width, pick] of [[1024, "one"], [1024, "all"], [1280, "one"], [1280, "all"], [1296, "one"], [1440, "all"]] as const) {
  test(`the selection bar keeps the header usable at ${width}px with ${pick} selected`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await gotoMocked(page);
    if (pick === "all") await page.getByRole("checkbox", { name: "Select all profiles on this page" }).check();
    else await page.getByRole("checkbox", { name: "Select profile Beta Research" }).check();
    await expect(page.getByText(pick === "all" ? "2 selected" : "1 selected")).toBeVisible();

    const hidden = await page.evaluate(() => {
      const header = document.querySelector("[data-testid=browsers-header]")!;
      const bounds = header.getBoundingClientRect();
      return [...header.querySelectorAll("button")]
        .filter((b) => {
          const r = b.getBoundingClientRect();
          const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          return r.right > bounds.right + 0.5 || r.left < bounds.left - 0.5 || !(hit && b.contains(hit));
        })
        .map((b) => b.textContent?.trim() || b.getAttribute("aria-label"));
    });
    expect(hidden).toEqual([]);
    await expect(page.getByRole("button", { name: "New profile" })).toBeInViewport({ ratio: 1 });
  });
}

// A second quick click landed on the wrong row because the table moved down
// when the selection bar appeared.
for (const width of [1024, 1280]) test(`selecting profiles does not move the table at ${width}px`, async ({ page }) => {
  await page.setViewportSize({ width, height: 800 });
  await gotoMocked(page);
  const selectAll = page.getByRole("checkbox", { name: "Select all profiles on this page" });
  const top = async () => (await selectAll.boundingBox())!.y;
  const before = await top();

  await page.getByRole("checkbox", { name: "Select profile Beta Research" }).check();
  await expect(page.getByText("1 selected")).toBeVisible();
  expect(await top()).toBe(before);

  await selectAll.check();
  await expect(page.getByText("2 selected")).toBeVisible();
  expect(await top()).toBe(before);
});

// Every row is its own CSS grid, so an `auto` actions track sized by its own
// buttons lets the header (whose actions cell is empty) lay out differently.
async function columnLefts(page: Page, grid: string) {
  return page.evaluate((selector) =>
    [...document.querySelectorAll(selector)].map((row) =>
      [...row.children]
        .filter((cell) => getComputedStyle(cell).display !== "none")
        .map((cell) => Math.round(cell.getBoundingClientRect().left)),
    ), grid);
}

for (const width of [2560, 2200, 1720, 1500, 1296, 1024, 900]) {
  test(`table headers stay over their columns at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 860 });
    await gotoMocked(page);
    await expect(page.getByText("Beta Research")).toBeVisible();
    const [head, ...rows] = await columnLefts(page, ".t-cols");
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(row).toEqual(head);

    await page.getByRole("button", { name: "Proxies" }).click();
    await expect(page.getByText("US Sanitize 1")).toBeVisible();
    const [proxyHead, ...proxyRows] = await columnLefts(page, ".p-cols");
    expect(proxyRows.length).toBeGreaterThan(0);
    for (const row of proxyRows) expect(row).toEqual(proxyHead);
  });
}

// Just above and below each place where a table gives up a column.
test("no window width hides the row actions of a table", async ({ page }) => {
  await gotoMocked(page);
  for (const [tab, row, grid] of [["Browsers", "Beta Research", ".t-cols"], ["Proxies", "US Sanitize 1", ".p-cols"]]) {
    await page.locator("aside").getByRole("button", { name: tab }).click();
    await expect(page.getByText(row).first()).toBeVisible();
    for (const width of [1024, 1100, 1101, 1160, 1161, 1200, 1201, 1280, 1366, 1367, 1400, 1401]) {
      await page.setViewportSize({ width, height: 800 });
      const cut = await page.locator(grid).last().evaluate((e) => {
        let box = e.parentElement!;
        while (getComputedStyle(box).overflowX === "visible") box = box.parentElement!;
        return Math.round(e.lastElementChild!.getBoundingClientRect().right - box.getBoundingClientRect().right);
      });
      expect(cut, `${tab} at ${width}px`).toBeLessThanOrEqual(0);
    }
  }
});

test("a start in progress keeps the columns aligned on a 2560px screen", async ({ page }) => {
  // The root font is 16px here, so "Cancel" is the widest label the Start button shows.
  await page.setViewportSize({ width: 2560, height: 1200 });
  await gotoMocked(page, "/?e2e=slow-launch");
  const start = page.getByRole("button", { name: "Start profile VN Automation 001 - No Proxy" });
  await start.click();
  await expect(start).toHaveText("Cancel");
  const [head, ...rows] = await columnLefts(page, ".t-cols");
  for (const row of rows) expect(row).toEqual(head);
  await start.click();
  await expect(start).toHaveText("Start");
});

test("the page header keeps its place on pages without a search box", async ({ page }) => {
  await gotoMocked(page);
  const heading = page.getByRole("heading", { level: 1 });
  await expect(heading).toHaveText("Browsers");
  await expect(page.getByRole("button", { name: "Browsers" })).toHaveAttribute("aria-current", "page");

  const tops: number[] = [];
  // Extensions and Automation have a search box; Trash, Fingerprints and Settings do not.
  for (const [name, title] of [["Extensions", "Extensions"], ["Trash", "Trash"], ["Fingerprints", "Fingerprint Library"], ["Automation", "Automation"], ["Settings", "Settings"]]) {
    await page.getByRole("button", { name, exact: true }).click();
    await expect(heading).toHaveText(title);
    await expect(page.getByRole("button", { name, exact: true })).toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("button", { name: "Browsers" })).not.toHaveAttribute("aria-current", "page");
    tops.push(Math.round((await heading.boundingBox())!.y));
  }
  expect(new Set(tops).size).toBe(1);
});

test("empty states read in the chosen language", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "vi"));
  await gotoMocked(page, "/?e2e=proxies-empty");
  // The folder tab that lists every profile used to say "All" in every language.
  await expect(page.getByRole("button", { name: /^Tất cả/ })).toBeVisible();
  await page.getByRole("button", { name: "Proxy", exact: true }).click();
  await expect(page.getByText("Thêm một máy chủ SOCKS5/HTTP(S) để hồ sơ đi qua nó.")).toBeVisible();
  await page.getByRole("button", { name: "Vân tay" }).click();
  await expect(page.getByRole("heading", { name: "Chưa có vân tay nào" })).toBeVisible();
});

test("the fingerprint library states a GPU mismatch once and keeps the cards quiet", async ({ page }) => {
  await gotoMocked(page, "/?e2e=fingerprints");
  await page.getByRole("button", { name: "Fingerprints", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "2 of 3 fingerprints claim GPU features" })).toBeVisible();
  // One icon per mismatched card, named for screen readers, with no word repeated on every card.
  await expect(page.getByRole("button", { name: "GPU mismatch" })).toHaveCount(2);
  await expect(page.getByText("GPU mismatch", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "GPU mismatch" }).first().click();
  await expect(page.getByRole("dialog")).toContainText("This fingerprint does not fit this machine");
  await page.getByRole("dialog").getByRole("button", { name: "Close", exact: true }).last().click();
  // Remove is a named icon on user cards only, and is not drawn as a red error button.
  const remove = page.getByRole("button", { name: "Remove Win RTX 3060" });
  await expect(remove).toBeVisible();
  await expect(remove).not.toHaveText("✕");
  await expect(page.getByRole("button", { name: /^Remove / })).toHaveCount(2);
});

test("client rects noise explains itself and warns only while it is on", async ({ page }) => {
  await gotoMocked(page);

  await page.getByRole("button", { name: "Edit profile VN Automation 001 - No Proxy" }).click();
  // The kit names the first tab after its label ("Client rects Auto noise"); the second follows it.
  const realTab = page.getByRole("tab", { name: /^Client rects/ });
  const autoTab = realTab.locator("xpath=following-sibling::*[1]");
  const note = page.getByText("Sites can detect this noise: best left off");
  const icon = note.locator("xpath=..").locator("svg");
  await expect(note).toBeVisible();
  // Off: a plain line; on: the same line with the warning icon.
  await expect(icon).toHaveCount(0);
  await autoTab.click();
  await expect(icon).toHaveCount(1);
  await realTab.click();
  await expect(icon).toHaveCount(0);
});

test("an automation can be put on a schedule", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("shardx.lang", "vi"));
  await gotoMocked(page);
  await page.getByRole("button", { name: "Tự động hoá", exact: true }).click();
  await page.getByRole("button", { name: "Dự án mới" }).first().click();

  await page.getByRole("checkbox", { name: "Tự chạy theo lịch" }).check();
  await page.getByLabel("Bắt đầu lúc").fill("07:30");
  await page.getByRole("combobox", { name: "Hồ sơ cho các lần chạy theo lịch" }).click();
  await page.getByRole("option", { name: "Beta Research" }).click();
  const days = page.getByRole("group", { name: "Các ngày" });
  // Leaving out the weekend.
  await days.getByRole("button", { name: "Thứ Bảy" }).click();
  await days.getByRole("button", { name: "Chủ Nhật" }).click();
  await expect(days.getByRole("button", { name: "Thứ Bảy" })).toHaveAttribute("aria-pressed", "false");
  await page.getByRole("button", { name: "Lưu", exact: true }).click();

  await expect
    .poll(async () => JSON.parse((await page.locator("html").getAttribute("data-e2e-saved-automation")) ?? "{}").run?.schedule)
    .toMatchObject({ enabled: true, profile_id: "profile-beta", at: "07:30", every_minutes: 0, days: [1, 2, 3, 4, 5] });
  await expect(page.getByText("hồ sơ này đang có một lần tự động hoá khác chạy")).toBeVisible();
});
