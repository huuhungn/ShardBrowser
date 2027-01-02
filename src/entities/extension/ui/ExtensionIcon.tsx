import { cn } from "@proxyshard/shardx-ui-kit";
import { tagColor } from "../../tag";

/** An extension's own icon, or its first letter in a colour its name keeps. */
export function ExtensionIcon({ src, name, loading, small, className }: {
  src: string | null | undefined;
  name: string;
  /** The icon is on its way: an empty tile, so no letter flashes first. */
  loading?: boolean;
  /** For a line of text instead of a card. */
  small?: boolean;
  className?: string;
}) {
  const box = cn("shrink-0", small ? "size-4 rounded-[3px]" : "size-10 rounded-lg", className);
  if (src) return <img src={src} alt="" width={40} height={40} className={cn(box, "object-contain")} />;
  return (
    <span
      aria-hidden="true"
      data-color={loading ? undefined : tagColor(name, [])}
      className={cn(
        "grid place-items-center font-semibold uppercase leading-none",
        loading ? "bg-bg-weak-50" : "ext-letter",
        small ? "text-[9px]" : "text-[18px]",
        box,
      )}
    >
      {!loading && ([...name.trim()][0] ?? "?")}
    </span>
  );
}
