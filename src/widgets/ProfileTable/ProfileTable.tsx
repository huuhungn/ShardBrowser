import { useEffect, useMemo, useRef, useState } from "react";
import { Button, Checkbox, cn, Pagination } from "@proxyshard/shardx-ui-kit";
import { ChevronDownIcon, ShardLogo } from "../../shared/icons";
import { EmptyState } from "../../shared/ui/EmptyState";
import { useContextMenu } from "../../shared/hooks/useContextMenu";
import {
  activeFilterCount,
  useProfile,
  useVisibleProfiles,
  useProxyMap,
  useSharedExitNames,
  type ProfileSortKey,
} from "../../entities/profile";
import {
  ProfileInlineEditor,
  FromTemplateButton,
  NewProfileButton,
} from "../../features/manage-profiles";
import { ProfileRow } from "./ProfileRow";
import { useT } from "../../shared/i18n";

const PAGE_SIZE = 20;

/// A column title that sorts by its column. The arrow keeps its room while
/// hidden, so sorting never moves the title.
function SortHeading({ column, label }: { column: ProfileSortKey; label: string }) {
  const t = useT();
  const sort = useProfile((s) => (s.sort?.key === column ? s.sort : null));
  const cycleSort = useProfile((s) => s.cycleSort);
  const button = useRef<HTMLButtonElement>(null);
  const sorted = !!sort;
  // A narrower window hides some columns: an order nobody can see or change ends.
  useEffect(() => {
    if (!sorted) return;
    const check = () => { if (!button.current?.getClientRects().length) useProfile.setState({ sort: null }); };
    window.addEventListener("resize", check);
    return () => window.removeEventListener("resize", check);
  }, [sorted]);
  const title = t(
    !sort ? "profileTable.sortBy" : sort.desc ? "profileTable.sortedDown" : "profileTable.sortedUp",
    { column: label },
  );
  return (
    <button
      ref={button}
      type="button"
      title={title}
      aria-label={title}
      onClick={() => cycleSort(column)}
      className={cn(
        "group flex max-w-full cursor-pointer items-center gap-0.5 rounded-4 border-0 bg-transparent px-0 py-1.5 -my-1.5 transition-colors",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-base",
        sort ? "text-text-strong-950" : "text-inherit hover:text-text-strong-950",
      )}
      style={{ font: "inherit", letterSpacing: "inherit", textTransform: "inherit" }}
    >
      <span className="truncate">{label}</span>
      <ChevronDownIcon
        className={cn(
          "size-3 shrink-0 transition-[opacity,transform] duration-150",
          sort ? "opacity-100" : "opacity-0 group-hover:opacity-60 group-focus-visible:opacity-60",
          !sort?.desc && "rotate-180",
        )}
      />
    </button>
  );
}

export function ProfileTable() {
  const t = useT();
  const selected = useProfile((s) => s.selected);
  const selectProfiles = useProfile((s) => s.selectProfiles);
  const expanded = useProfile((s) => s.expanded);
  const folder = useProfile((s) => s.folder);
  const search = useProfile((s) => s.search);
  const setSearch = useProfile((s) => s.setSearch);
  const filters = useProfile((s) => s.filters);
  const clearFilters = useProfile((s) => s.clearFilters);
  const filtered = activeFilterCount(filters) > 0;
  const sort = useProfile((s) => s.sort);

  const visible = useVisibleProfiles();
  const proxyMap = useProxyMap();
  const sharedNames = useSharedExitNames();
  const ctx = useContextMenu();

  // Pagination of the (filtered) profile list.
  const [page, setPage] = useState(1);
  const pageCount = Math.max(1, Math.ceil(visible.length / PAGE_SIZE));
  // Reset to page 1 when the filter changes; clamp if the list shrank.
  useEffect(() => { setPage(1); }, [folder, search, sort]);
  useEffect(() => { if (page > pageCount) setPage(pageCount); }, [pageCount, page]);
  const paged = useMemo(
    () => visible.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE),
    [visible, page],
  );

  // The page follows an open editor: one opened from elsewhere (the command
  // palette) may sit on another page, and a sort can move its row there.
  // Runs after the reset above, which the same command can trigger.
  const expandedAt = expanded ? visible.findIndex((p) => p.id === expanded) : -1;
  useEffect(() => {
    if (expandedAt >= 0) setPage(Math.floor(expandedAt / PAGE_SIZE) + 1);
  }, [expanded, expandedAt, sort]);

  // Scroll the expanded editor into view after the expand animation.
  useEffect(() => {
    if (!expanded || expanded === "__new__") return;
    const t = setTimeout(() => {
      const el = document.querySelector<HTMLElement>(".row-expanded .inline-editor");
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      el?.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center" });
    }, 60);
    return () => clearTimeout(t);
  }, [expanded]);

  const heading = (key: ProfileSortKey, label: string, className?: string) => (
    <div className={className}>
      <SortHeading column={key} label={label} />
    </div>
  );

  const allPageSelected = paged.length > 0 && paged.every((p) => selected.has(p.id));
  const anyPageSelected = paged.some((p) => selected.has(p.id));

  return (
    <>
      <div className="overflow-x-auto overflow-y-hidden rounded-lg bg-bg-white-0 shadow-[var(--shadow-xs)] ring-1 ring-inset ring-stroke-soft-200">
        <div className="t-cols whitespace-nowrap border-b border-stroke-soft-200 bg-bg-weak-50 text-subheading-2xs text-text-soft-400">
          <div></div>
          <div>
            <Checkbox
              aria-label={t("profileTable.selectAllProfilesOnThisPage")}
              title={t("profileTable.selectAllOnThisPage")}
              // Header checkbox toggles only visible page rows; other pages preserved.
              checked={allPageSelected}
              indeterminate={anyPageSelected && !allPageSelected}
              onChange={(e) => selectProfiles(e.target.checked, paged)}
            />
          </div>
          {heading("name", t("profileTable.name"))}
          {heading("status", t("profileTable.status"))}
          {heading("proxy", t("profileTable.proxy"))}
          {heading("notes", t("profileTable.notes"), "head-notes")}
          {heading("time", t("profileTable.time"), "head-time")}
          {heading("lastRun", t("profileTable.lastRun"), "head-lastrun")}
          <div></div>
        </div>
        {expanded === "__new__" && (
          <div className="row-expanded row-new relative border-t border-stroke-soft-200 first:border-t-0">
            <ProfileInlineEditor />
          </div>
        )}
        {paged.map((p) => (
          <ProfileRow
            key={p.id}
            profile={p}
            proxy={p.proxy_id ? proxyMap[p.proxy_id] ?? null : null}
            sharedWith={p.shared_exit_key ? sharedNames.get(p.shared_exit_key) : undefined}
            onMenu={ctx.open}
          />
        ))}
        {/* An open editor whose profile is filtered out has no row to show either. */}
        {visible.length === 0 && expanded !== "__new__" && (
          search || filtered ? (
            <EmptyState
              icon={<ShardLogo />}
              title={t("profileTable.noMatchingProfiles")}
              body={search ? t("ui.nothingMatchesQuery", { query: search }) : t("profileTable.noneMatchTheFilters")}
              actions={
                <>
                  {search && (
                    <Button variant="neutral" mode="stroke" size="xsmall" onClick={() => setSearch("")}>
                      {t("profileTable.clearSearch")}
                    </Button>
                  )}
                  {filtered && (
                    <Button variant="neutral" mode="stroke" size="xsmall" onClick={clearFilters}>
                      {t("profile.clearFilters")}
                    </Button>
                  )}
                </>
              }
            />
          ) : (
            <EmptyState
              icon={<ShardLogo />}
              title={folder && folder !== "all" ? t("profileTable.folderIsEmpty") : t("profileTable.noProfilesYet")}
              body={folder && folder !== "all"
                ? t("profileTable.folderHasNoProfiles", { folder })
                : t("profileTable.pickAFingerprintTemplateToStartFromA")}
              actions={<><FromTemplateButton /><NewProfileButton /></>}
            />
          )
        )}
      </div>
      {pageCount > 1 && (
        <div className="flex items-center justify-center py-3 pb-1">
          <Pagination
            page={page}
            totalPages={pageCount}
            asLinks={false}
            onPageChange={setPage}
            infoLabel={(p, total) => t("profileTable.pageInfo", { p, total, n: visible.length })}
          />
        </div>
      )}
      {ctx.node}
    </>
  );
}
