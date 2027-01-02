import { cn } from "@proxyshard/shardx-ui-kit";
import { RouteIcon } from "../../../shared/icons";
import { useT } from "../../../shared/i18n";
import { proxyLabel } from "../lib/useProxy";
import type { ProxyEntry } from "../model/types";

/// Names the proxy the traffic goes through first. A deleted one reads as a
/// problem: nothing that uses this proxy can start.
export function ProxyViaMark({ via, proxies }: { via?: string; proxies: ProxyEntry[] }) {
  const t = useT();
  if (!via) return null;
  const first = proxies.find((p) => p.id === via);
  return (
    <span
      className={cn("flex min-w-0 max-w-full items-center gap-1 text-paragraph-xs", first ? "text-text-sub-600" : "text-error-base")}
      data-testid="proxy-via"
      title={first ? t("proxy.viaTitle", { name: proxyLabel(first) }) : t("proxy.viaDeletedHint")}
    >
      <RouteIcon className="size-3.5 shrink-0" />
      {/* The problem wraps rather than lose its last word. */}
      <span className={first ? "truncate" : undefined}>{first ? t("proxy.via", { name: proxyLabel(first) }) : t("proxy.viaDeleted")}</span>
      {!first && <span className="sr-only">{t("proxy.viaDeletedHint")}</span>}
    </span>
  );
}
