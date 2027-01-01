import { cn } from "@proxyshard/shardx-ui-kit";

/** An extension's own icon, or its first letter. */
export function ExtensionIcon({ src, name, className = "size-10" }: {
  src: string | null | undefined;
  name: string;
  className?: string;
}) {
  return src ? (
    <img src={src} alt="" width={40} height={40} className={cn("shrink-0 rounded-lg object-contain", className)} />
  ) : (
    <span
      aria-hidden="true"
      className={cn(
        "grid shrink-0 place-items-center rounded-lg bg-primary-alpha-10 text-label-sm uppercase text-primary-base",
        className,
      )}
    >
      {[...name.trim()][0] ?? "?"}
    </span>
  );
}
