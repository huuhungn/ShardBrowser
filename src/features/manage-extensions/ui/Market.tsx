import { useEffect, useMemo, useState } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { Button, Input, cn } from "@proxyshard/shardx-ui-kit";
import { EmptyState } from "../../../shared/ui/EmptyState";
import {
  AdsIcon, AmazonMarkIcon, AppsIcon, BriefcaseIcon, NavExtensionsIcon, PaletteIcon, SearchIcon, ShopifyMarkIcon,
  StoreIcon, WarningIcon,
} from "../../../shared/icons";
import {
  CATALOG, CATEGORIES, ExtensionIcon, accessText, storePage, useExtensions, useMarket,
  type MarketItem,
} from "../../../entities/extension";
import { useLang, useT } from "../../../shared/i18n";

const CATEGORY_ICON: Record<string, typeof AppsIcon> = {
  etsy: StoreIcon, amazon: AmazonMarkIcon, shopify: ShopifyMarkIcon, ads: AdsIcon, design: PaletteIcon, work: BriefcaseIcon,
};

const STORE_SEARCH = "https://chromewebstore.google.com/search/";

function Card({ item, libraryId, adding, onAdd }: {
  item: MarketItem;
  /** Its library id when it is already there. */
  libraryId: string | undefined;
  adding: boolean;
  onAdd: () => void;
}) {
  const t = useT();
  const lang = useLang((s) => s.lang);
  const icon = useMarket((s) => s.icons[item.icon_url]);
  const busy = useExtensions((s) => s.busy);
  const setAssigning = useExtensions((s) => s.setAssigning);
  const number = (n: number) =>
    new Intl.NumberFormat(lang, { notation: "compact", maximumFractionDigits: 1 }).format(n);
  const can = item.access ? accessText(item.access) : "";
  return (
    <article aria-label={item.name} className="flex flex-col gap-2.5 rounded-xl bg-bg-white-0 p-3.5 ring-1 ring-inset ring-stroke-soft-200">
      <div className="flex items-start gap-2.5">
        <ExtensionIcon src={icon} name={item.name} loading={icon === null} />
        <div className="min-w-0 flex-1">
          <h3 className="m-0 truncate text-label-xs text-text-strong-950" title={item.name}>{item.name}</h3>
          <p className="m-0 mt-0.5 truncate text-paragraph-xs tabular-nums text-text-sub-600">
            {[
              item.rating !== null && item.ratings > 0
                && t("extensions.market.rating", { r: item.rating.toFixed(1), n: number(item.ratings) }),
              item.users > 0 && t("extensions.market.users", { n: number(item.users) }),
            ].filter(Boolean).join(" · ")}
          </p>
        </div>
      </div>
      <p className="m-0 line-clamp-3 min-h-[3.6em] text-paragraph-xs text-text-sub-600" title={item.description}>
        {item.description}
      </p>
      {can && (
        <p className="m-0 line-clamp-2 text-paragraph-xs text-text-sub-600" title={accessText(item.access!, true)}>
          <span className="text-text-strong-950">{t("extensions.access.can")}</span> {can}
        </p>
      )}
      <div className="mt-auto flex items-center justify-between gap-2">
        <button
          type="button"
          aria-label={t("extensions.market.pageOf", { name: item.name })}
          className="text-paragraph-xs text-text-sub-600 hover:text-text-strong-950 hover:underline"
          onClick={() => { openUrl(storePage(item.id)).catch(() => {}); }}
        >
          {t("extensions.fromStore")}
        </button>
        {libraryId ? (
          <Button variant="neutral" mode="stroke" size="2xsmall" onClick={() => setAssigning(libraryId)}>
            {t("extensions.market.added")}
          </Button>
        ) : (
          <Button
            mode="lighter" size="2xsmall" disabled={busy} isLoading={adding}
            aria-label={t("extensions.market.addNamed", { name: item.name })}
            onClick={onAdd}
          >
            {adding ? t("extensions.link.downloading") : t("extensions.market.add")}
          </Button>
        )}
      </div>
    </article>
  );
}

/** Picks for online sellers, and a search of the whole Chrome Web Store. */
export function Market() {
  const t = useT();
  const lang = useLang((s) => s.lang);
  const { query, status, error, results, search, loadIcons } = useMarket();
  const library = useExtensions((s) => s.items);
  const addFromStore = useExtensions((s) => s.addFromStore);
  const [draft, setDraft] = useState(query);
  const [category, setCategory] = useState("");
  const [adding, setAdding] = useState("");

  const items = useMemo<MarketItem[]>(
    () => query
      ? results
      : CATALOG.filter((i) => !category || i.category === category)
        .map((i) => ({ ...i, description: i.description[lang] })),
    [query, results, category, lang],
  );
  useEffect(() => { void loadIcons(items.map((i) => i.icon_url)); }, [items, loadIcons]);
  const added = useMemo(
    () => new Map(library.filter((e) => e.store_id).map((e) => [e.store_id, e.id])),
    [library],
  );

  const add = async (id: string) => {
    setAdding(id);
    await addFromStore(id);
    setAdding("");
  };
  const clear = () => { setDraft(""); void search(""); };
  const openStore = () => { openUrl(STORE_SEARCH + encodeURIComponent(query)).catch(() => {}); };

  return (
    <>
      <form
        role="search"
        className="mb-3 flex items-center gap-2"
        onSubmit={(ev) => { ev.preventDefault(); void search(draft); }}
      >
        <div className="max-w-[560px] flex-1">
          <Input
            type="search"
            inputSize="small"
            aria-label={t("extensions.market.search")}
            placeholder={t("extensions.market.search")}
            leftIcon={<SearchIcon className="size-4" />}
            value={draft}
            onChange={(ev) => {
              setDraft(ev.target.value);
              // Emptied with the box's own clear button or by hand: back to the picks.
              if (!ev.target.value && query) void search("");
            }}
          />
        </div>
        <Button type="submit" size="small" disabled={!draft.trim() || status === "loading"}>
          {t("extensions.market.searchButton")}
        </Button>
      </form>

      {query ? (
        <div className="mb-3 flex items-center justify-between gap-3">
          <p role="status" className="m-0 min-w-0 truncate text-paragraph-xs text-text-sub-600">
            {status === "loading"
              ? t("extensions.market.searching", { q: query })
              : status === "ready" && results.length > 0
                ? t("extensions.market.found", { n: results.length, q: query })
                : ""}
          </p>
          <Button variant="neutral" mode="ghost" size="xsmall" onClick={clear}>{t("extensions.market.back")}</Button>
        </div>
      ) : (
        <div role="group" aria-label={t("extensions.market.categories")} className="mb-3 flex flex-wrap gap-1.5">
          {["", ...CATEGORIES].map((c) => {
            const Icon = CATEGORY_ICON[c] ?? AppsIcon;
            return (
              <button
                key={c || "all"}
                type="button"
                aria-pressed={category === c}
                onClick={() => setCategory(c)}
                className={cn(
                  "flex items-center gap-1.5 rounded-6 px-2.5 py-1.5 text-paragraph-xs ring-1 ring-inset transition-colors",
                  category === c
                    ? "bg-primary-alpha-10 text-primary-base ring-primary-alpha-24"
                    : "text-text-sub-600 ring-stroke-soft-200 hover:bg-bg-weak-50 hover:text-text-strong-950",
                )}
              >
                <Icon className="size-4" />
                {t(`extensions.market.category.${c || "all"}`)}
              </button>
            );
          })}
        </div>
      )}

      {status === "error" ? (
        <EmptyState
          card
          icon={<WarningIcon className="size-6" />}
          title={t("extensions.market.failed")}
          body={error}
          actions={
            <>
              <Button size="small" onClick={() => { void search(query); }}>{t("common.retry")}</Button>
              <Button size="small" variant="neutral" mode="stroke" onClick={openStore}>{t("extensions.market.openStore")}</Button>
            </>
          }
        />
      ) : status === "ready" && items.length === 0 ? (
        <EmptyState
          card
          icon={<NavExtensionsIcon className="size-6" />}
          title={t("extensions.market.nothing", { q: query })}
          body={t("extensions.market.nothingBody")}
        />
      ) : (
        <div
          aria-busy={status === "loading"}
          className="grid grid-cols-[repeat(auto-fill,minmax(280px,1fr))] gap-2.5 pb-4"
        >
          {status === "loading"
            ? Array.from({ length: 6 }, (_, i) => (
              <div key={i} className="h-44 rounded-xl bg-bg-weak-50 ring-1 ring-inset ring-stroke-soft-200" />
            ))
            : items.map((i) => (
              <Card
                key={i.id} item={i} libraryId={added.get(i.id)} adding={adding === i.id}
                onAdd={() => { void add(i.id); }}
              />
            ))}
        </div>
      )}

      {status === "ready" && (
        <p className="m-0 pb-6 text-paragraph-xs text-text-sub-600">
          {query ? t("extensions.market.moreHelp") : t("extensions.market.picksHelp")}{" "}
          {query && (
            <button type="button" className="text-primary-base hover:underline" onClick={openStore}>
              {t("extensions.market.openStore")}
            </button>
          )}
        </p>
      )}
    </>
  );
}
