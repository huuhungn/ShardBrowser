import { useEffect, useMemo, useState } from "react";
import { Button, Checkbox, Pagination } from "@proxyshard/shardx-ui-kit";
import { RouteIcon } from "../../shared/icons";
import { EmptyState } from "../../shared/ui/EmptyState";
import { SelectAllStrip } from "../../shared/ui/SelectAllStrip";
import { SortHeading } from "../../shared/ui/SortHeading";
import { useContextMenu } from "../../shared/hooks/useContextMenu";
import { useProxy, useVisibleProxies, useProfileCountByProxy, type ProxySortKey } from "../../entities/proxy";
import { NewProxyButton } from "../../features/manage-proxies";
import { ProxyRow } from "./ProxyRow";
import { useT } from "../../shared/i18n";

const PROXY_PAGE_SIZE = 20;

export function ProxyTable() {
  const t = useT();
  const selectProxy = useProxy((s) => s.selectProxy);
  const proxySel = useProxy((s) => s.proxySel);
  const search = useProxy((s) => s.search);
  const setSearch = useProxy((s) => s.setSearch);
  const sort = useProxy((s) => s.sort);
  const cycleSort = useProxy((s) => s.cycleSort);

  const visible = useVisibleProxies();
  const profileCountByProxy = useProfileCountByProxy();
  const ctx = useContextMenu();

  const [proxyPage, setProxyPage] = useState(1);
  const proxyPageCount = Math.max(1, Math.ceil(visible.length / PROXY_PAGE_SIZE));
  useEffect(() => {
    if (proxyPage > proxyPageCount) setProxyPage(proxyPageCount);
  }, [proxyPageCount, proxyPage]);
  // A new search or order starts at its first page.
  useEffect(() => { setProxyPage(1); }, [search, sort]);
  const pagedProxies = useMemo(
    () => visible.slice((proxyPage - 1) * PROXY_PAGE_SIZE, proxyPage * PROXY_PAGE_SIZE),
    [visible, proxyPage],
  );

  const allPageSelected = pagedProxies.length > 0 && pagedProxies.every((p) => proxySel.has(p.id));
  const anyPageSelected = pagedProxies.some((p) => proxySel.has(p.id));
  const offerAll = allPageSelected && visible.some((p) => !proxySel.has(p.id));

  const heading = (key: ProxySortKey, label: string, className?: string) => (
    <div className={className}>
      <SortHeading
        label={label}
        sort={sort?.key === key ? sort : null}
        onSort={() => cycleSort(key)}
        onHidden={() => useProxy.setState({ sort: null })}
      />
    </div>
  );

  return (
    <>
      <div className="overflow-x-auto overflow-y-hidden rounded-12 bg-bg-white-0 shadow-[var(--shadow-xs)] ring-1 ring-inset ring-stroke-soft-200">
        <div
          data-table-head
          className={`p-cols relative w-full justify-between border-b border-stroke-soft-200 bg-bg-weak-50 text-subheading-2xs text-text-soft-400${offerAll ? " [&>:nth-child(n+2)]:invisible" : ""}`}
        >
          <div>
            <Checkbox
              title={t("proxyTable.selectAllOnThisPage")}
              checked={allPageSelected}
              indeterminate={anyPageSelected && !allPageSelected}
              onChange={(e) => selectProxy(e.target.checked, pagedProxies)}
            />
          </div>
          {heading("name", t("proxyTable.name"))}
          {heading("kind", t("proxyTable.type"))}
          {heading("host", t("proxyTable.hostPort"))}
          {heading("country", t("proxyTable.country"), "head-country")}
          {heading("profiles", t("proxyTable.profiles"), "head-profiles")}
          {heading("test", t("proxyTable.testResult"))}
          <div></div>
          {offerAll && (
            <SelectAllStrip className="left-[54px]" total={visible.length} onSelectAll={() => selectProxy(true, visible)} />
          )}
        </div>
        {pagedProxies.map((p) => (
          <ProxyRow
            key={p.id}
            proxy={p}
            profileCount={profileCountByProxy[p.id] ?? 0}
            onMenu={ctx.open}
          />
        ))}
        {/* A search that hides every proxy is not an empty list: offering
            "add a proxy" there buries the ones the user already has. */}
        {visible.length === 0 && (search ? (
          <EmptyState
            icon={<RouteIcon className="size-6" />}
            title={t("proxyTable.noMatchingProxies")}
            body={t("ui.nothingMatchesQuery", { query: search })}
            actions={
              <Button variant="neutral" mode="stroke" size="xsmall" onClick={() => setSearch("")}>
                {t("proxyTable.clearSearch")}
              </Button>
            }
          />
        ) : (
          <EmptyState
            icon={<RouteIcon className="size-6" />}
            title={t("proxyTable.noProxiesYet")}
            body={t("proxyTable.addEndpointHint")}
            actions={<NewProxyButton />}
          />
        ))}
      </div>
      {proxyPageCount > 1 && (
        <div className="flex items-center justify-center py-3 pb-1">
          <Pagination
            page={proxyPage}
            totalPages={proxyPageCount}
            asLinks={false}
            onPageChange={setProxyPage}
            infoLabel={(p, total) => t("proxyTable.pageInfo", { p, total, n: visible.length })}
          />
        </div>
      )}
      {ctx.node}
    </>
  );
}
