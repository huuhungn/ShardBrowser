import { Button } from "@proxyshard/shardx-ui-kit";
import { useT } from "../i18n";

/// Under a table header once its page is ticked: takes in the rows of the other pages.
export function SelectAllStrip({ onPage, total, onSelectAll }: {
  onPage: number;
  total: number;
  onSelectAll: () => void;
}) {
  const t = useT();
  return (
    <div className="flex items-center justify-center gap-2 border-b border-stroke-soft-200 bg-primary-alpha-10 px-4 py-1 text-paragraph-xs text-text-sub-600">
      <span>{t("ui.pageSelected", { n: onPage })}</span>
      <Button variant="primary" mode="ghost" size="2xsmall" onClick={onSelectAll}>
        {t("ui.selectAllN", { n: total })}
      </Button>
    </div>
  );
}
