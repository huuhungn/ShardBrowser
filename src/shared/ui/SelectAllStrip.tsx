import { Button } from "@proxyshard/shardx-ui-kit";
import { useT } from "../i18n";

/// Lies over the column titles of a table header once its page is ticked, and
/// takes in the rows of the other pages. It has no height of its own: a row that
/// moves under the cursor gets the next click.
export function SelectAllStrip({ total, onSelectAll, className }: {
  total: number;
  onSelectAll: () => void;
  className: string;
}) {
  const t = useT();
  return (
    <div role="status" className={`visible! absolute inset-y-0 right-0 flex items-center gap-2 text-paragraph-xs text-text-sub-600 ${className}`}>
      <span>{t("ui.pageSelected")}</span>
      <Button
        variant="neutral"
        mode="stroke"
        size="2xsmall"
        onClick={(e) => {
          // This button goes away; the keyboard stays in the header.
          e.currentTarget.closest("[data-table-head]")?.querySelector("input")?.focus();
          onSelectAll();
        }}
      >
        {t("ui.selectAllN", { n: total })}
      </Button>
    </div>
  );
}
