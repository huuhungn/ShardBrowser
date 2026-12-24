import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { cn, useTheme, fold } from "@proxyshard/shardx-ui-kit";
import {
  AddIcon, GlobeIcon, MoonIcon, NavAutomationIcon, NavBookmarksIcon, NavBrowsersIcon,
  NavExtensionsIcon, NavFingerprintsIcon, NavSettingsIcon, NavShopIcon, NavTrashIcon,
  RouteIcon, SearchIcon, SunIcon,
} from "../../shared/icons";
import { useProfile, type ProfileMeta } from "../../entities/profile";
import { translate, useLang, useT } from "../../shared/i18n";
import { HOST_OS } from "../../shared/lib/utils";
import { revealTheme } from "../../shared/lib/themeReveal";
import { useNav } from "../../shared/model/navigation";
import { usePalette } from "../../shared/model/palette";
import type { Section } from "../../shared/types";

type Command = {
  id: string;
  label: string;
  /// What Enter does, shown at the end of the row.
  verb: string;
  icon: ReactNode;
  /// Second line of a profile: folder, tags.
  detail?: string;
  /// Also matched, never shown.
  keywords?: string;
  run: () => void;
  /// Ctrl/Cmd+Enter.
  edit?: () => void;
  /// Ends a running browser, so never what a bare Enter does on opening.
  stops?: boolean;
};

const MAX_ROWS = 50;
/// Profiles offered before anything is typed.
const RECENT = 6;
const byText = new Intl.Collator("en", { numeric: true });

const PAGES: [Section, string, ReactNode][] = [
  ["browsers", "sidebar.browsers", <NavBrowsersIcon className="size-4" />],
  ["proxies", "common.proxies", <RouteIcon className="size-4" />],
  ["proxyshard", "sidebar.proxyshard", <NavShopIcon className="size-4" />],
  ["automation", "sidebar.automation", <NavAutomationIcon className="size-4" />],
  ["fingerprints", "common.fingerprints", <NavFingerprintsIcon className="size-4" />],
  ["extensions", "sidebar.extensions", <NavExtensionsIcon className="size-4" />],
  ["bookmarks", "sidebar.bookmarks", <NavBookmarksIcon className="size-4" />],
  ["trash", "sidebar.trash", <NavTrashIcon className="size-4" />],
  ["settings", "sidebar.settings", <NavSettingsIcon className="size-4" />],
];
const SETTINGS = ["startup", "language", "network", "mcp", "api", "tags", "data", "advanced"];

/// Lower is better; -1 when some typed word is nowhere in the command.
function score(c: Command, q: string): number {
  const label = fold(c.label);
  const hay = `${label} ${fold(`${c.detail ?? ""} ${c.keywords ?? ""}`)}`;
  if (!q.split(/\s+/).every((w) => hay.includes(w))) return -1;
  if (label.startsWith(q)) return 0;
  if (label.includes(` ${q}`)) return 1;
  return label.includes(q) ? 2 : 3;
}

/// Ctrl/Cmd+P: start, stop or edit any profile and reach any page by typing.
/// Opens and closes without animation: it is used far too often for one.
export function CommandPalette() {
  const open = usePalette((s) => s.open);
  const setOpen = usePalette((s) => s.setOpen);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== "p") return;
      // Also keeps the webview's print dialog away.
      e.preventDefault();
      if (e.repeat) return;
      const { open: isOpen, setOpen: set } = usePalette.getState();
      // A dialog that asks something is answered first.
      if (!isOpen && document.querySelector('[aria-modal="true"]')) return;
      set(!isOpen);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return open ? <Palette onClose={() => setOpen(false)} /> : null;
}

function Palette({ onClose }: { onClose: () => void }) {
  const t = useT();
  const lang = useLang((s) => s.lang);
  const setLang = useLang((s) => s.setLang);
  const { resolvedTheme, setTheme } = useTheme();
  const setSection = useNav((s) => s.setSection);
  const goTo = useNav((s) => s.goTo);
  const profiles = useProfile((s) => s.profiles);
  const running = useProfile((s) => s.running);
  const startBusy = useProfile((s) => s.startBusy);
  const [query, setQuery] = useState("");
  // By id, not by place: the list can grow or shrink while it is open.
  const [active, setActive] = useState<string>();
  const dialog = useRef<HTMLDialogElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const order = useRef(new Map<string, number>());

  // <dialog> brings the focus trap, Escape and focus return with it. A layout
  // effect, because it can only give the focus back while still in the page.
  useLayoutEffect(() => {
    const el = dialog.current;
    el?.showModal();
    return () => el?.close();
  }, []);
  // Only the Browsers page watches which profiles run, and a wrong Start/Stop
  // here would be acted on.
  useEffect(() => {
    const store = useProfile.getState();
    void store.init();
    return store.startProcessPolling();
  }, []);

  const commands = useMemo<Command[]>(() => {
    const store = useProfile.getState();
    // Both languages find a command, whichever one is on screen.
    const both = (key: string) => `${translate("en", key)} ${translate("vi", key)}`;
    const profile = (p: ProfileMeta): Command => ({
      id: `profile-${p.id}`,
      label: p.name,
      detail: [p.folder, ...p.tags].filter(Boolean).join(" · "),
      keywords: `${p.notes} ${p.id}`,
      verb: t(running[p.id] ? "profileTable.stop" : startBusy.has(p.id) ? "profileTable.cancelStart" : "profileTable.start"),
      icon: (
        <span className={running[p.id] ? "row-running" : undefined}>
          <span className={cn("block size-[7px] rotate-45", running[p.id] ? "shard-on" : "bg-bg-sub-300")} />
        </span>
      ),
      stops: !!running[p.id],
      // The row on the Browsers page shows the start's progress and any failure.
      run: () => { setSection("browsers"); void store.startStop(p); },
      edit: () => {
        setSection("browsers");
        store.setFolder("all");
        store.setSearch("");
        store.clearFilters();
        if (useProfile.getState().expanded !== p.id) void store.expand(p.id);
      },
    });
    // Running first, then the last started, as they were on opening: a row must
    // not move away under the pointer when a browser starts or ends.
    if (!order.current.size) {
      order.current = new Map([...profiles].sort((a, b) =>
        Number(!!running[b.id]) - Number(!!running[a.id])
        || byText.compare(b.last_launched_at ?? "", a.last_launched_at ?? "")).map((p, i) => [p.id, i]));
    }
    const place = (p: ProfileMeta) => order.current.get(p.id) ?? Infinity;
    const sorted = [...profiles].sort((a, b) => place(a) - place(b) || 0);
    const go = t("palette.open");
    const act = t("palette.run");
    return [
      ...sorted.map(profile),
      {
        id: "new-profile", label: t("profile.newProfile"), keywords: both("profile.newProfile"), verb: act,
        icon: <AddIcon className="size-4" />,
        run: () => { setSection("browsers"); store.newProfile(); },
      },
      ...PAGES.map(([section, key, icon]): Command => ({
        id: `page-${section}`, label: t(key), keywords: both(key), verb: go, icon, run: () => setSection(section),
      })),
      ...SETTINGS.map((name): Command => ({
        id: `settings-${name}`,
        label: `${t("sidebar.settings")}: ${t(`settings.nav.${name}`)}`,
        keywords: `${both("sidebar.settings")} ${both(`settings.nav.${name}`)}`,
        verb: go,
        icon: <NavSettingsIcon className="size-4" />,
        run: () => goTo("settings", `settings-${name}`),
      })),
      {
        id: "theme",
        label: t(resolvedTheme === "dark" ? "palette.lightTheme" : "palette.darkTheme"),
        keywords: `${both("palette.lightTheme")} ${both("palette.darkTheme")}`,
        verb: act,
        icon: resolvedTheme === "dark" ? <SunIcon className="size-4" /> : <MoonIcon className="size-4" />,
        run: () => revealTheme(() => setTheme(resolvedTheme === "dark" ? "light" : "dark")),
      },
      {
        id: "language", label: t("palette.otherLanguage"),
        keywords: `${both("palette.otherLanguage")} ${both("settings.language.title")}`, verb: act, icon: <GlobeIcon className="size-4" />,
        run: () => setLang(lang === "vi" ? "en" : "vi"),
      },
    ];
  }, [profiles, running, startBusy, lang, resolvedTheme]); // eslint-disable-line react-hooks/exhaustive-deps -- t only changes with lang

  const q = fold(query.trim());
  const found = useMemo(() => {
    if (!q) return commands.filter((c, i) => i < RECENT || !c.id.startsWith("profile-"));
    return commands
      .map((c) => ({ c, s: score(c, q) }))
      .filter((x) => x.s >= 0)
      .sort((a, b) => a.s - b.s)
      .map((x) => x.c);
  }, [commands, q]);
  const rows = found.slice(0, MAX_ROWS);
  const chosen = rows.findIndex((c) => c.id === active);
  const at = chosen >= 0 ? chosen : q ? 0 : rows.findIndex((c) => !c.stops);
  const current: Command | undefined = rows[at];
  useEffect(() => { setActive(current?.id); }, [q]); // eslint-disable-line react-hooks/exhaustive-deps -- only a new search chooses again

  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  }, [at, found]);

  const choose = (action?: () => void) => {
    if (!action) return;
    // Closed first, so the focus is back on the page before the command moves it.
    dialog.current?.close();
    action();
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    // Enter and arrows belong to an input method while it composes.
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (rows.length) setActive(rows[(at + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length].id);
    } else if (e.key === "Enter") {
      e.preventDefault();
      choose(e.ctrlKey || e.metaKey ? current?.edit : current?.run);
    }
  };
  const mod = HOST_OS === "macOS" ? "⌘" : "Ctrl";

  return (
    <dialog
      ref={dialog}
      aria-label={t("palette.title")}
      className="command-palette mx-auto mt-[14vh] w-[min(600px,calc(100vw-32px))] flex-col overflow-hidden rounded-2xl border-0 bg-bg-white-0 p-0 text-text-strong-950 shadow-[var(--shadow-md)] ring-1 ring-stroke-soft-200 open:flex"
      // Development mode mounts twice, and the first close is reported after the second open.
      onClose={() => { if (!dialog.current?.open) onClose(); }}
      onClick={(e) => { if (e.target === e.currentTarget) dialog.current?.close(); }}
    >
      <div className="flex items-center gap-2.5 border-b border-stroke-soft-200 px-4">
        <SearchIcon className="size-4 shrink-0 text-text-soft-400" />
        <input
          autoFocus
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          aria-activedescendant={current ? `palette-${current.id}` : undefined}
          aria-label={t("palette.title")}
          placeholder={t("palette.placeholder")}
          autoComplete="off"
          spellCheck={false}
          className="h-12 min-w-0 flex-1 border-0 bg-transparent text-paragraph-sm text-text-strong-950 outline-none placeholder:text-text-soft-400"
          value={query}
          onChange={(e) => { setQuery(e.target.value); setActive(undefined); }}
          onKeyDown={onKeyDown}
        />
      </div>
      <div ref={list} id="palette-list" role="listbox" aria-label={t("palette.title")} className="max-h-[min(400px,50vh)] overflow-y-auto p-1.5">
        {rows.map((c, i) => (
          <div
            key={c.id}
            id={`palette-${c.id}`}
            role="option"
            aria-selected={i === at}
            className={cn("flex cursor-pointer items-center gap-3 rounded-lg px-2.5 py-2", i === at && "bg-bg-weak-50 outline-2 -outline-offset-2 outline-primary-base")}
            // Not mouseenter: a list scrolled by the arrow keys would hand the
            // choice to whatever slides under a resting pointer.
            onMouseMove={() => { if (i !== at) setActive(c.id); }}
            onClick={() => choose(c.run)}
          >
            <span className="grid w-4 shrink-0 place-items-center text-icon-soft-400">{c.icon}</span>
            <span dir="auto" title={c.label} className="min-w-0 shrink-0 truncate text-label-xs [max-width:70%]">{c.label}</span>
            <span title={c.detail} className="min-w-0 flex-1 truncate text-paragraph-xs text-text-sub-600">{c.detail}</span>
            <span className={cn("shrink-0 text-paragraph-xs", i === at ? "text-text-strong-950" : "text-text-sub-600")}>{c.verb}</span>
          </div>
        ))}
      </div>
      <p role="status" className={cn("m-0 text-center text-paragraph-sm text-text-sub-600 [overflow-wrap:anywhere]", !rows.length && "px-4 pb-8 pt-5")}>
        {!rows.length && t("ui.nothingMatchesQuery", { query: query.trim() })}
      </p>
      <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-stroke-soft-200 px-4 py-2 text-paragraph-xs text-text-sub-600">
        <span>{t("palette.hintMove")}</span>
        {current && <span>Enter: {current.verb}</span>}
        {current?.edit && <span>{mod}+Enter: {t("common.edit")}</span>}
        {found.length > rows.length && <span className="ml-auto">{rows.length} / {found.length}</span>}
      </div>
    </dialog>
  );
}
