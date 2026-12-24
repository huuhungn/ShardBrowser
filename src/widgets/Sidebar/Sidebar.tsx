import { useEffect, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { openUrl } from "@tauri-apps/plugin-opener";
import { Button, cn } from "@proxyshard/shardx-ui-kit";
import Badge from "../../shared/ui/Badge";
import {
  NavBrowsersIcon,
  RouteIcon,
  NavShopIcon,
  NavFingerprintsIcon,
  NavSettingsIcon,
  NavExtensionsIcon,
  NavAutomationIcon,
  NavBookmarksIcon,
  NavTrashIcon,
  CopyIcon,
  DocsIcon,
  SearchIcon,
  ShardLogo,
} from "../../shared/icons";
import { clip } from "../../shared/lib/clipboard";
import { toast } from "../../shared/model/toast";
import { HOST_OS, withUtm } from "../../shared/lib/utils";
import type { Section } from "../../shared/types";
import { useNav } from "../../shared/model/navigation";
import { usePalette } from "../../shared/model/palette";
import { ThemeSwitch } from "../../features/ThemeSwitch";
import { UpdaterPill } from "../UpdaterPill";
import { useT } from "../../shared/i18n";

export function Sidebar() {
  const t = useT();
  const section = useNav((s) => s.section);
  const setSection = useNav((s) => s.setSection);
  const goTo = useNav((s) => s.goTo);
  const setPaletteOpen = usePalette((s) => s.setOpen);

  const sections: { label: string; items: { id: Section; label: string; svg: ReactNode }[] }[] = [
    {
      label: t("sidebar.workspace"),
      items: [
        { id: "browsers", label: t("sidebar.browsers"), svg: <NavBrowsersIcon className="size-[18px]" /> },
        { id: "proxies", label: t("common.proxies"), svg: <RouteIcon className="size-[18px]" /> },
        { id: "proxyshard", label: t("sidebar.proxyshard"), svg: <NavShopIcon className="size-[18px]" /> },
        { id: "automation", label: t("sidebar.automation"), svg: <NavAutomationIcon className="size-[18px]" /> },
      ],
    },
    {
      label: t("sidebar.library"),
      items: [
        { id: "fingerprints", label: t("common.fingerprints"), svg: <NavFingerprintsIcon className="size-[18px]" /> },
        { id: "extensions", label: t("sidebar.extensions"), svg: <NavExtensionsIcon className="size-[18px]" /> },
        { id: "bookmarks", label: t("sidebar.bookmarks"), svg: <NavBookmarksIcon className="size-[18px]" /> },
      ],
    },
    {
      label: t("sidebar.system"),
      items: [
        { id: "trash", label: t("sidebar.trash"), svg: <NavTrashIcon className="size-[18px]" /> },
        { id: "settings", label: t("sidebar.settings"), svg: <NavSettingsIcon className="size-[18px]" /> },
      ],
    },
  ];

  // Automation/MCP quick widget (fills the sidebar's lower space).
  const [autoUrl, setAutoUrl] = useState("");
  useEffect(() => {
    invoke<{ base_url: string; enabled: boolean }>("api_info")
      .then((i) => setAutoUrl(i.enabled ? i.base_url : ""))
      .catch(() => {});
  }, []);

  return (
    <aside className="flex min-h-0 flex-col border-r border-stroke-soft-200 bg-bg-white-0 py-2.5 pl-5 pr-2.5">
      <div className="flex items-center gap-2.5 pb-3.5 pt-1.5 text-label-sm font-bold tracking-tight text-text-strong-950">
        <span className="text-primary-base"><ShardLogo /></span>
        <span>ShardX</span>
        <button
          type="button"
          title={t("palette.title")}
          aria-label={t("palette.title")}
          aria-keyshortcuts="Control+P Meta+P"
          onClick={() => setPaletteOpen(true)}
          className="-my-1 ml-auto flex cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-lg border-0 bg-bg-weak-50 px-2 py-1 text-paragraph-xs font-normal text-text-sub-600 ring-1 ring-inset ring-stroke-soft-200 transition-colors hover:text-text-strong-950 hover:ring-stroke-sub-300"
        >
          <SearchIcon className="size-3.5" />
          {HOST_OS === "macOS" ? "⌘P" : "Ctrl\u00a0P"}
        </button>
      </div>
      <nav className="-mx-1 min-h-0 overflow-y-auto px-1">
        {sections.map((sec) => (
          <div key={sec.label} className="mt-3.5 flex flex-col gap-1.5 first:mt-1 short:mt-1.5 short:gap-0.5">
            <div className="px-2 pb-1.5 text-subheading-2xs text-text-soft-400">{sec.label}</div>
            {sec.items.map((it) => (
              <button
                key={it.id}
                className={cn(
                  "relative flex cursor-pointer items-center gap-2.5 rounded-lg border-0 px-2.5 py-[7px] text-left text-label-xs transition-colors",
                  section === it.id
                    ? "bg-primary-alpha-10 text-primary-base"
                    : "bg-transparent text-text-sub-600 hover:bg-bg-weak-50 hover:text-text-strong-950",
                )}
                aria-current={section === it.id ? "page" : undefined}
                onClick={() => setSection(it.id)}
              >
                <span
                  className={cn(
                    "grid w-5 place-items-center",
                    section === it.id ? "text-primary-base" : "text-icon-soft-400",
                  )}
                >
                  {it.svg}
                </span>
                <span>{it.label}</span>
              </button>
            ))}
          </div>
        ))}
      </nav>
      <div className="mt-auto shrink-0 border-t border-stroke-soft-200 pt-2">
        <div className="mb-2.5 flex flex-col gap-[7px] rounded-xl bg-bg-weak-50 p-2.5 ring-1 ring-inset ring-stroke-soft-200">
          <div className="flex items-center justify-between">
            <span className="text-subheading-2xs text-text-soft-400">{t("sidebar.automationApi")}</span>
            {autoUrl && (
              <Badge color="success" variant="filled" size="small" dot>
                {t("sidebar.apiOn")}
              </Badge>
            )}
          </div>
          {autoUrl ? (
            <button
              className="flex w-full cursor-pointer items-center justify-between gap-1.5 rounded-lg bg-bg-white-0 px-2 py-[5px] text-paragraph-xs text-text-sub-600 ring-1 ring-inset ring-stroke-soft-200 transition-colors hover:text-text-strong-950 hover:ring-stroke-sub-300"
              title={t("sidebar.copyApiBaseUrl")}
              onClick={() => { clip.write(autoUrl); toast.ok(t("sidebar.copiedAPIURL")); }}
            >
              <span className="mono truncate">{autoUrl.replace(/^https?:\/\//, "")}</span>
              <CopyIcon className="size-3.5 shrink-0" />
            </button>
          ) : (
            <div className="text-paragraph-xs text-text-soft-400">{t("sidebar.apiOffEnableInSettings")}</div>
          )}
          <Button
            variant="neutral"
            mode="ghost"
            size="xsmall"
            className="w-full"
            onClick={() => goTo("settings", "settings-mcp")}
          >
            {t("sidebar.setUpMcp")}
          </Button>
          <Button
            variant="neutral"
            mode="ghost"
            size="xsmall"
            className="w-full short:hidden"
            leftIcon={<DocsIcon className="size-4" />}
            onClick={() => {
              openUrl(withUtm("https://docs.proxyshard.com/eng/shardx-launcher-api/binding-and-lifecycle?fallback=true")).catch(() => {});
            }}
            title={t("sidebar.openTheFullAutomationApiReferenceOnD")}
          >
            {t("sidebar.documentation")}
          </Button>
        </div>
        <ThemeSwitch />
        <UpdaterPill />
      </div>
    </aside>
  );
}
