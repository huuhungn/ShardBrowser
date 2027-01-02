import { useEffect, useState } from "react";
import { Button, SegmentControl } from "@proxyshard/shardx-ui-kit";
import { Topbar } from "../../shared/ui/Topbar";
import { useStoreChanged } from "../../shared/hooks/useStoreChanged";
import { HOST_OS } from "../../shared/lib/utils";
import { useExtensions } from "../../entities/extension";
import { useProfile } from "../../entities/profile";
import { BrowsersMetrics } from "../../widgets/ProfileTable/BrowsersMetrics";
import { FolderTabs } from "../../widgets/ProfileTable/FolderTabs";
import { ProfileToolbar } from "../../widgets/ProfileTable/ProfileToolbar";
import { ProfileTable } from "../../widgets/ProfileTable/ProfileTable";
import { LiveWall } from "../../widgets/LiveWall/LiveWall";
import {
  BulkActionsBar,
  ProfileTemplatePicker,
  ProfileFolderModal,
  ProfileQuickEdit,
  ProfileCopies,
  TwoFactor,
} from "../../features/manage-profiles";
import { FolderSetDialog } from "../../features/manage-extensions";
import { useT } from "../../shared/i18n";

export function BrowsersPage() {
  const init = useProfile((s) => s.init);
  const reload = useProfile((s) => s.reload);
  const initExtensions = useExtensions((s) => s.init);
  const reloadExtensions = useExtensions((s) => s.reload);
  const startProcessPolling = useProfile((s) => s.startProcessPolling);
  const search = useProfile((s) => s.search);
  const setSearch = useProfile((s) => s.setSearch);
  const status = useProfile((s) => s.status);
  const error = useProfile((s) => s.error);

  const t = useT();
  const [view, setView] = useState<"list" | "live">("list");

  useEffect(() => { init(); }, [init]);
  // The rows show the icons of what each profile loads.
  useEffect(() => { void initExtensions(); }, [initExtensions]);
  // Poll real child-process status (anchors the uptime clock, refreshes totals).
  useEffect(() => startProcessPolling(), [startProcessPolling]);
  // Pick up profiles/proxies created via the automation API or MCP live.
  useStoreChanged((kinds) => {
    void reload();
    // A renamed or deleted folder changes the sets, so "profiles" counts too.
    if (kinds.has("extensions") || kinds.has("profiles")) void reloadExtensions();
  });

  return (
    <section className="flex flex-col">
      <Topbar crumbs={[t("nav.workspace"), t("browsers.title")]} search={search} onSearch={setSearch} />

      <BrowsersMetrics />

      <div data-testid="browsers-header" className="mb-3.5 flex flex-col gap-3.5">
        {/* The selection bar shares the title row, which has room for it at
            minWidth 1024, so selecting a profile does not push the table down. */}
        <div className="flex min-h-8 flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <h1 className="m-0 text-title-h5 text-text-strong-950">{t("browsers.title")}</h1>
          <BulkActionsBar />
        </div>
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0 flex-[1_1_24rem]">
            <FolderTabs />
          </div>
          <ProfileToolbar>
            {/* Only Windows can draw another program's window. */}
            {HOST_OS === "Windows" && (
              <div className="w-max whitespace-nowrap">
                <SegmentControl
                  size="small"
                  value={view}
                  items={[{ value: "list", label: t("live.list") }, { value: "live", label: t("live.live") }]}
                  onChange={(v) => setView(v as "list" | "live")}
                />
              </div>
            )}
          </ProfileToolbar>
        </div>
      </div>

      {status === "loading" && (
        <div role="status" className="px-6 py-14 text-center text-paragraph-sm text-text-sub-600">
          {t("browsers.loading")}
        </div>
      )}

      {status === "error" && (
        <div role="alert" className="flex flex-col items-center gap-2.5 px-6 py-14 text-center">
          <h3 className="m-0 text-label-sm text-text-strong-950">{t("browsers.loadFailed")}</h3>
          <p className="m-0 max-w-[420px] text-paragraph-sm text-text-sub-600">{error}</p>
          <Button variant="neutral" mode="stroke" size="xsmall" onClick={() => { void init(); }}>
            {t("common.retry")}
          </Button>
        </div>
      )}

      {status === "ready" && (view === "live"
        ? <LiveWall onShowList={() => setView("list")} />
        : <ProfileTable />)}

      <FolderSetDialog />
      <ProfileTemplatePicker />
      <ProfileFolderModal />
      <ProfileQuickEdit />
      <ProfileCopies />
      <TwoFactor />
    </section>
  );
}
