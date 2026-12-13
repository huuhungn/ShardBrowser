import type { LastLaunch } from "../../../entities/profile";
import { CountryFlag } from "../../../shared/ui/CountryFlag";
import { useT } from "../../../shared/i18n";

const HINT = "m-0 text-paragraph-xs text-text-soft-400";

/// One line under a field: what the last launch made of it. An auto field says
/// where its value comes from and shows the last one; a fixed field speaks only
/// when the page saw something other than what is set here.
export function ResolvedHint({ label, auto, current, resolved, viaProxy, launched }: {
  label: string;
  auto: boolean;
  /// The value set in the form; ignored while `auto`.
  current: string;
  /// What the last launch resolved; empty or absent when unknown.
  resolved?: string | null;
  viaProxy: boolean;
  /// Whether the profile has launched; an auto value is not known before that.
  launched: boolean;
}) {
  const t = useT();
  if (!auto && (!resolved || resolved === current)) return null;
  const how = auto
    ? t(viaProxy ? "resolved.autoFromProxy" : "resolved.autoFromOwnIp")
    : t("resolved.fixedDiffers", { value: resolved ?? "" });
  const last = !auto ? "" : resolved
    ? ` · ${t("resolved.lastValue", { value: resolved })}`
    : launched ? "" : ` · ${t("resolved.notLaunched")}`;
  return (
    <p className={HINT} data-testid="resolved-hint">
      {label}: {how}{last}
    </p>
  );
}

const FALLBACK_SOURCE: Record<string, string> = {
  "cached-snapshot": "resolved.sourceCached",
  "country-tag": "resolved.sourceCountry",
  host: "resolved.sourceHost",
};

/// The parts of a launch that no field edits: the voices the page lists, where
/// the proxy exited, and a warning when the auto values came from a fallback.
export function ResolvedFacts({ last }: { last: LastLaunch }) {
  const t = useT();
  const fallback = FALLBACK_SOURCE[last.source];
  return (
    <>
      {last.voices.length > 0 && (
        <p className={HINT} data-testid="resolved-voices">
          {t("resolved.voices", { names: last.voices.join(", ") })}
        </p>
      )}
      {fallback && (
        <p className="m-0 text-paragraph-xs text-warning-base" data-testid="resolved-fallback">
          {t("resolved.fallback", { source: t(fallback) })}
        </p>
      )}
    </>
  );
}

/// Where the proxy exited at the last launch, under the proxy picker.
export function ResolvedExit({ last }: { last: LastLaunch }) {
  const t = useT();
  if (!last.exit_ip) return null;
  return (
    <p className={`${HINT} flex flex-wrap items-center gap-1.5`} data-testid="resolved-exit">
      {t("resolved.exit", { where: "" })}
      <CountryFlag cc={last.exit_country} />
      <span className="mono">{[last.exit_country, last.exit_ip].filter(Boolean).join(" · ")}</span>
    </p>
  );
}
