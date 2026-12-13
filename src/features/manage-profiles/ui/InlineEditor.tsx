import { useEffect, useMemo, useState } from "react";
import { Button, SegmentControl, Switch, Textarea } from "@proxyshard/shardx-ui-kit";
import { Field } from "../../../shared/ui/Field";
import { NumField } from "../../../shared/ui/NumField";
import { Pair } from "../../../shared/ui/Pair";
import { PortList } from "../../../shared/ui/PortList";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { SelectField } from "../../../shared/ui/SelectField";
import { ColorSwatches } from "../../../shared/ui/ColorSwatches";
import { ExtensionPicker } from "./ExtensionPicker";
import { ProxySelect } from "./ProxySelect";
import { ResolvedExit, ResolvedFacts, ResolvedHint } from "./ResolvedHint";
import { HOST_OS } from "../../../shared/lib/utils";
import {
  AUTO_TZ, AUTO_LANG, TIMEZONES, locales,
  MEMORY_OPTIONS, CPU_OPTIONS, MEDIA_COUNT_OPTIONS, OS_OPTIONS,
} from "../../../shared/constants";
import type { ProfileForm, GeoMode, LastLaunch, WebRtcMode } from "../../../entities/profile";
import type { FingerprintEntry } from "../../../entities/fingerprint";
import { proxyLastTest, type ProxyEntry } from "../../../entities/proxy";
import { claimsMobile, enrichPicksForPreset } from "../../../entities/profile";
import { useGpuCompat } from "../../../shared/model/gpuCompat";
import { IncompatibleWarningModal } from "../../gpu-compat";
import { useT } from "../../../shared/i18n";

function SectionHeading({ children }: { children: React.ReactNode }) {
  return (
    <div className="mb-0.5 flex items-center gap-1.5 text-subheading-2xs text-primary-base">
      {children}
    </div>
  );
}

export function InlineEditor({
  draft, setDraft, proxies, fingerprints, onSave, onCancel, error, lastLaunch,
}: {
  draft: ProfileForm;
  setDraft: (f: ProfileForm) => void;
  proxies: ProxyEntry[];
  /// What the profile's last launch resolved; absent before its first launch.
  lastLaunch?: LastLaunch | null;
  fingerprints: FingerprintEntry[];
  onSave: () => void;
  /// Save rejection to show inline; the toast alone is too easy to miss.
  error?: string | null;
  onCancel: () => void;
}) {
  const t = useT();
  const f = draft;
  const u = <K extends keyof ProfileForm>(k: K, v: ProfileForm[K]) => setDraft({ ...f, [k]: v });
  const isNew = !f.id;
  // What the last launch resolved holds only for the proxy it went through.
  const stale = !!lastLaunch && (f.proxy_id ?? "") !== lastLaunch.proxy_id;
  const ll = stale ? null : lastLaunch ?? null;
  const launched = !!lastLaunch;
  // A new profile that gets a proxy starts with everything the proxy can decide
  // on auto; an existing profile keeps what it has.
  const pickProxy = (id: string | null) =>
    setDraft(isNew && id
      ? { ...f, proxy_id: id, timezone: AUTO_TZ, language: AUTO_LANG, geo_mode: "auto" }
      : { ...f, proxy_id: id });
  // One-click proxies for a new profile: the ones whose latest test connected
  // first, then untested ones; a proxy whose latest test failed is not offered.
  const [quickPicks, setQuickPicks] = useState<ProxyEntry[]>([]);
  useEffect(() => {
    if (!isNew || f.proxy_id) return;
    let live = true;
    void Promise.all(proxies.slice(0, 40).map(async (p) => {
      const snap = await proxyLastTest(p.id).catch(() => null);
      const connected = snap && (snap.status ?? (snap.tcp_ms != null ? "working" : "failed")) !== "failed";
      return { p, rank: !snap ? 1 : connected ? 0 : 2 };
    })).then((all) => {
      if (live) setQuickPicks(all.filter((x) => x.rank < 2).sort((a, b) => a.rank - b.rank).slice(0, 4).map((x) => x.p));
    });
    return () => { live = false; };
  }, [isNew, f.proxy_id, proxies]);
  const geoText = (lat: number, lng: number) => `${lat.toFixed(2)}, ${lng.toFixed(2)}`;

  // OS filter init from bound fingerprint's platform; new profile uses host OS.
  const currentFp = fingerprints.find((x) => x.id === f.gpu_preset_id);
  const [osFilter, setOsFilter] = useState<string>(
    (currentFp?.platform as string) ?? HOST_OS
  );
  const gpusForOs = useMemo(
    () => fingerprints.filter((fp) => fp.platform === osFilter),
    [fingerprints, osFilter],
  );

  // Which library fingerprints this machine can actually wear. The verdict is
  // advisory: it steers the RANDOM pick away from a self-contradicting profile
  // and warns on a deliberate one, but never refuses the operator's choice.
  const compatById = useGpuCompat((s) => s.byId);
  const suppressed = useGpuCompat((s) => s.suppressed);
  const loadCompat = useGpuCompat((s) => s.load);
  useEffect(() => { void loadCompat(); }, [loadCompat]);

  const [pendingGpu, setPendingGpu] = useState<string | null>(null);

  /// Pick GPU = full fingerprint snap; toStored carries lib.payload at save.
  const setGpu = async (id: string) => {
    const fp = fingerprints.find((x) => x.id === id);
    if (!fp) return;
    const nav = fp.payload?.navigator ?? {};
    // Ask Rust for the same hw + platform_version triplet save uses.
    let picks: { hardware_concurrency?: number; device_memory?: number; platform_version?: string } = {};
    try {
      picks = await enrichPicksForPreset(id);
    } catch {
      // Fall back to preset's nav defaults if Rust enrich fails.
    }
    setDraft({
      ...f,
      gpu_preset_id: id,
      hardware_concurrency: picks.hardware_concurrency ?? nav.hardware_concurrency ?? f.hardware_concurrency,
      device_memory: picks.device_memory ?? nav.device_memory ?? f.device_memory,
      platform_version: picks.platform_version ?? f.platform_version,
      user_agent: nav.user_agent ?? f.user_agent,
    });
  };

  // Snap unknown / empty gpu_preset_id to a random GPU of the active OS.
  // Prefer one this host can back; fall back to the whole pool rather than
  // leaving the profile without a fingerprint.
  useEffect(() => {
    if (fingerprints.length === 0) return;
    const exists = fingerprints.some((g) => g.id === f.gpu_preset_id);
    if (!exists) {
      const base = gpusForOs.length > 0 ? gpusForOs : fingerprints;
      const fitting = base.filter((g) => compatById[g.id]?.compatible !== false);
      const pool = fitting.length > 0 ? fitting : base;
      const pick = pool[Math.floor(Math.random() * pool.length)];
      if (pick) setGpu(pick.id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fingerprints, osFilter, f.gpu_preset_id, compatById]);

  /// A deliberate pick of an unbackable fingerprint asks once, then obeys.
  const chooseGpu = (id: string) => {
    const verdict = compatById[id];
    if (verdict && !verdict.compatible && !suppressed) {
      setPendingGpu(id);
      return;
    }
    void setGpu(id);
  };

  const pickOs = (os: string) => {
    setOsFilter(os);
    // Switch GPU to first of new OS if current doesn't match.
    if (currentFp && currentFp.platform !== os) {
      const first = fingerprints.find((g) => g.platform === os);
      if (first) setGpu(first.id);
    }
  };

  return (
    <div className="inline-editor relative border-t border-stroke-soft-200 bg-bg-weak-50 px-[18px] py-3.5 pl-[22px]">
      <div className="absolute left-0 top-0 h-full w-[3px] bg-primary-base" />
      <div className="grid grid-cols-3 gap-4">
        {/* ----- col 1: identity + hardware ----- */}
        <div className="flex flex-col gap-4">
          <SectionHeading>{t("profile.identity")}</SectionHeading>
          <Field label={t("profile.profileName")} value={f.name} onChange={(v) => u("name", v)} placeholder={t("profile.eGShopPl1")} />

          <label className="flex flex-col gap-1">
            <span className="text-label-base font-medium text-text-strong-900">{t("profile.operatingSystem")}</span>
            <SegmentControl
              size="small"
              className="w-full *:flex-1"
              value={osFilter}
              items={OS_OPTIONS.map((o) => ({ value: o.id, label: o.label }))}
              onChange={pickOs}
            />
          </label>

          <label className="flex flex-col gap-1">
            <CSSelect
              value={f.gpu_preset_id}
              onChange={(v) => chooseGpu(v)}
              title={t("profile.gpuDeviceFromFingerprintLibrary")}
              placeholder={t("fp.noneInLibraryForOs", { os: osFilter })}
              options={gpusForOs.map((g) => ({ value: g.id, label: g.label }))}
            />
          </label>

          <Field label={t("profile.userAgent")} value={f.user_agent} onChange={(v) => u("user_agent", v)} mono />

          <div className="grid grid-cols-2 gap-3">
            <SelectField
              label={t("profile.cpuCores")}
              value={f.hardware_concurrency}
              onChange={(v) => u("hardware_concurrency", v)}
              options={CPU_OPTIONS}
            />
            <SelectField
              label={t("profile.memoryGb")}
              value={f.device_memory}
              onChange={(v) => u("device_memory", v)}
              options={MEMORY_OPTIONS}
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <label className="flex flex-col gap-1">
              <span className="text-label-base font-medium text-text-strong-900">{t("profile.proxy")}</span>
              <ProxySelect
                value={f.proxy_id}
                proxies={proxies}
                onChange={pickProxy}
              />
            </label>
            {isNew && !f.proxy_id && quickPicks.length > 0 && (
              <div className="flex flex-col gap-1.5" data-testid="new-profile-proxy-picks">
                <p className="m-0 text-paragraph-xs text-text-soft-400">{t("profile.noProxyHint")}</p>
                <div className="flex flex-wrap gap-1.5">
                  {quickPicks.map((p) => (
                    <Button key={p.id} variant="neutral" mode="stroke" size="xsmall" onClick={() => pickProxy(p.id)}>
                      {t("profile.useSavedProxy", { name: p.name || `${p.host}:${p.port}` })}
                    </Button>
                  ))}
                </div>
              </div>
            )}
            {isNew && f.proxy_id && (
              <p className="m-0 text-paragraph-xs text-text-soft-400">{t("profile.newProxyHint")}</p>
            )}
            {ll && <ResolvedExit last={ll} />}
          </div>

          <ColorSwatches
            label={t("profile.colour")}
            value={f.color}
            onChange={(v) => u("color", v)}
          />
        </div>

        {/* ----- col 2: locale + noise ----- */}
        <div className="flex flex-col gap-4">
          <SectionHeading>{t("profile.locale")}</SectionHeading>
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
             
              <CSSelect
                value={f.timezone}
                title={t("profile.timezone")}
                onChange={(v) => u("timezone", v)}
                options={TIMEZONES.map((tz) => ({
                  value: tz,
                  label: tz === AUTO_TZ ? t("profile.autoFromProxyGeo") : tz,
                }))}
              />
            </label>
            <label className="flex flex-col gap-1">
             
              <CSSelect
                title={t("common.language")}
                value={f.language}
                onChange={(v) => u("language", v)}
                options={locales(t).map((l) => ({ value: l.code, label: l.label }))}
              />
            </label>
          </div>
          <div className="-mt-2 flex flex-col gap-1" data-testid="resolved-values">
            <ResolvedHint
              label={t("profile.timezone")}
              auto={f.timezone === AUTO_TZ}
              current={f.timezone}
              resolved={ll?.timezone}
              viaProxy={!!f.proxy_id}
              launched={launched}
            />
            <ResolvedHint
              label={t("common.language")}
              auto={f.language === AUTO_LANG}
              current={f.language}
              resolved={ll?.locale}
              viaProxy={!!f.proxy_id}
              launched={launched}
            />
            {ll && <ResolvedFacts last={ll} />}
            {stale && <p className="m-0 text-paragraph-xs text-text-soft-400" data-testid="resolved-stale">{t("resolved.previousProxy")}</p>}
          </div>

          <div className="mt-1.5">
            <SectionHeading>{t("profile.noise")}</SectionHeading>
          </div>
          <div className="grid grid-cols-2 gap-2 gap-x-3">
            <Pair label={t("profile.canvas")}        value={f.noise_canvas}        on={(v) => u("noise_canvas", v)} />
            <Pair label={t("profile.webgl")}         value={f.noise_webgl}         on={(v) => u("noise_webgl", v)} />
            <Pair label={t("profile.audio")}         value={f.noise_audio}         on={(v) => u("noise_audio", v)} />
            {/* Noised DOM sizes are ones no real Chrome reports, so sites can tell. */}
            <Pair label={t("profile.clientRects")}  value={f.noise_client_rects}  on={(v) => u("noise_client_rects", v)}
              note={t("profile.clientRectsNote")} warn={f.noise_client_rects === "auto"} />
            <Pair label={t("profile.sensors")}       value={f.noise_sensors}       on={(v) => u("noise_sensors", v)} />
            <Pair label={t("profile.fonts")}         value={f.noise_fonts}         on={(v) => u("noise_fonts", v)} onText={t("profile.noise")} />
          </div>

          <PortList
            label={t("profile.portsToBlock")}
            value={f.blocked_ports}
            onChange={(v) => u("blocked_ports", v)}
          />

          {/* A phone has no window to maximize. */}
          {!claimsMobile(f) && (
            <>
              <Switch
                label={t("profile.maximizedLabel")}
                checked={f.maximized}
                onChange={(checked) => u("maximized", checked)}
              />
              <p className="m-0 -mt-3 text-paragraph-xs text-text-soft-400">
                {t("profile.maximizedHelp")}
              </p>
            </>
          )}
        </div>

        {/* ----- col 3: privacy + media + notes ----- */}
        <div className="flex flex-col gap-4">
          <SectionHeading>{t("profile.privacy")}</SectionHeading>
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <CSSelect
                title={t("profile.webrtc")}
                value={f.webrtc}
                onChange={(v) => u("webrtc", v as WebRtcMode)}
                options={[
                  { value: "auto", label: t("profile.auto") },
                  { value: "tcp_only", label: t("profile.tcpOnly") },
                  { value: "block", label: t("profile.block") },
                ]}
              />
            </label>
            <label className="flex flex-col gap-1">
              <CSSelect
                title={t("profile.doNotTrack")}
                value={f.do_not_track ? "1" : "0"}
                onChange={(v) => u("do_not_track", v === "1")}
                options={[
                  { value: "0", label: t("profile.off") },
                  { value: "1", label: t("profile.onSendDNT1") },
                ]}
              />
            </label>
          </div>

          <label className="flex flex-col gap-1">
            <CSSelect
              title={t("profile.sessionRestore")}
              value={f.restore_session ? "1" : "0"}
              onChange={(v) => u("restore_session", v === "1")}
              options={[
                { value: "1", label: t("profile.reopenLastSessionSTabs") },
                { value: "0", label: t("profile.alwaysStartFresh") },
              ]}
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-label-base font-medium text-text-strong-900">{t("profile.geolocation")}</span>
            <SegmentControl
              size="small"
              className="w-full *:flex-1"
              value={f.geo_mode}
              items={(["auto", "manual"] as GeoMode[]).map((m) => ({
                value: m,
                label: m === "auto" ? t("profile.autoFromProxy") : t("profile.manualCoords"),
              }))}
              onChange={(v) => u("geo_mode", v as GeoMode)}
            />
          </label>
          {f.geo_mode === "manual" && (
            <div className="grid grid-cols-3 gap-3">
              <NumField label={t("profile.latitude")} value={f.geo_lat} onChange={(v) => u("geo_lat", v)} step={0.0001} />
              <NumField label={t("profile.longitude")} value={f.geo_lng} onChange={(v) => u("geo_lng", v)} step={0.0001} />
              <NumField label={t("profile.accuracyM")} value={f.geo_accuracy} onChange={(v) => u("geo_accuracy", v)} />
            </div>
          )}
          <ResolvedHint
            label={t("profile.geolocation")}
            auto={f.geo_mode === "auto"}
            current={geoText(f.geo_lat, f.geo_lng)}
            resolved={ll?.latitude != null && ll?.longitude != null ? geoText(ll.latitude, ll.longitude) : null}
            viaProxy={!!f.proxy_id}
            launched={launched}
          />

          <div className="mt-2.5">
            <SectionHeading>{t("profile.mediaDevices")}</SectionHeading>
          </div>
          <div className="grid grid-cols-3 gap-3">
            <SelectField label={t("profile.micIn")} value={f.media_audio_in} onChange={(v) => u("media_audio_in", v)} options={MEDIA_COUNT_OPTIONS} />
            <SelectField label={t("profile.speakers")} value={f.media_audio_out} onChange={(v) => u("media_audio_out", v)} options={MEDIA_COUNT_OPTIONS} />
            <SelectField label={t("profile.webcam")} value={f.media_video_in} onChange={(v) => u("media_video_in", v)} options={MEDIA_COUNT_OPTIONS} />
          </div>

          <div className="mt-2.5">
            <SectionHeading>{t("profile.extensions")}</SectionHeading>
          </div>
          <ExtensionPicker
            value={f.extensions}
            onChange={(v) => u("extensions", v)}
          />

          <Textarea
            label={t("common.notes")}
            rows={2}
            value={f.notes}
            onChange={(e) => u("notes", e.target.value)}
            placeholder={t("profile.freeFormNotes")}
          />
        </div>
      </div>
      <div className="mt-4 flex items-center justify-end gap-2.5 border-t border-stroke-soft-200 pt-3.5">
        {error && (
          <p role="alert" className="mr-auto m-0 text-paragraph-xs text-error-base">
            {error}
          </p>
        )}
        <Button variant="neutral" mode="stroke" size="small" onClick={onCancel}>{t("profile.cancel")}</Button>
        <Button variant="primary" mode="filled" size="small" onClick={onSave}>
          {f.id ? t("profile.saveChanges") : t("profile.createProfile")}
        </Button>
      </div>

      {pendingGpu && compatById[pendingGpu] && (
        <IncompatibleWarningModal
          compat={compatById[pendingGpu]}
          onKeep={() => {
            const id = pendingGpu;
            setPendingGpu(null);
            void setGpu(id);
          }}
          onCancel={() => setPendingGpu(null)}
        />
      )}
    </div>
  );
}
