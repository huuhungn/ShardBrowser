import { useEffect, useRef } from "react";
import { cn } from "@proxyshard/shardx-ui-kit";
import { ChevronDownIcon } from "../icons";
import { useT } from "../i18n";

/// A column title that sorts by its column. The arrow keeps its room while
/// hidden, so sorting never moves the title.
export function SortHeading({ label, sort, onSort, onHidden }: {
  label: string;
  /** This column's direction; null when the table is not sorted by it. */
  sort: { desc: boolean } | null;
  onSort: () => void;
  /** The window got too narrow for the sorted column. */
  onHidden: () => void;
}) {
  const t = useT();
  const button = useRef<HTMLButtonElement>(null);
  const hidden = useRef(onHidden);
  hidden.current = onHidden;
  const sorted = !!sort;
  // A narrower window hides some columns: an order nobody can see or change ends.
  useEffect(() => {
    if (!sorted) return;
    const check = () => { if (!button.current?.getClientRects().length) hidden.current(); };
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
      onClick={onSort}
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
