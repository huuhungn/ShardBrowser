import { useCallback, useEffect, useState } from "react";
import { Button, cn, DialogModal, Input } from "@proxyshard/shardx-ui-kit";
import { useProfile, type ProfileMeta } from "../../../entities/profile";
import {
  twoFactorCode, twoFactorProfiles, twoFactorRemove, twoFactorSet, type TwoFactorCode,
} from "../../../entities/profile/model/api";
import { clip } from "../../../shared/lib/clipboard";
import { confirmModal } from "../../../shared/lib/confirm";
import { safeUiError } from "../../../shared/lib/utils";
import { pollWhileVisible } from "../../../shared/lib/visiblePoll";
import { toast } from "../../../shared/lib/toast";
import { useT } from "../../../shared/i18n";

/// How a site prints a key, not a sentence to translate.
const KEY_EXAMPLE = "JBSW Y3DP EHPK 3PXP";
/// Under this many seconds a code is likely to expire while it is typed.
const LAST_SECONDS = 5;
const RADIUS = 20;
const AROUND = 2 * Math.PI * RADIUS;

/// Store-gated dialog with a profile's two-factor code. Renders nothing while closed.
export function TwoFactor() {
  const profile = useProfile((s) => s.twoFactorOf);
  return profile && <TwoFactorDialog key={profile.id} profile={profile} />;
}

function TwoFactorDialog({ profile }: { profile: ProfileMeta }) {
  const t = useT();
  const setTwoFactorOf = useProfile((s) => s.setTwoFactorOf);
  const close = () => setTwoFactorOf(null);

  // undefined while asking whether the profile has a secret, null when it has none.
  const [code, setCode] = useState<(TwoFactorCode & { until: number }) | null | undefined>();
  const [input, setInput] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  const show = useCallback((next: TwoFactorCode) => {
    setNow(Date.now());
    setCode({ ...next, until: Date.now() + next.left_ms });
  }, []);
  const read = useCallback(async () => {
    try {
      if ((await twoFactorProfiles()).includes(profile.id)) show(await twoFactorCode(profile.id));
      else setCode(null);
    } catch (e) {
      setCode(null);
      setError(safeUiError(e));
    }
  }, [profile.id, show]);
  useEffect(() => { void read(); }, [read]);

  const until = code?.until;
  useEffect(() => {
    if (!until) return;
    return pollWhileVisible(() => {
      setNow(Date.now());
      if (Date.now() >= until) void read();
    }, 1000, null);
  }, [until, read]);

  const save = async () => {
    if (!input.trim() || busy) return;
    setBusy(true);
    try {
      show(await twoFactorSet(profile.id, input));
      setInput("");
      setError("");
    } catch (e) {
      setError(safeUiError(e));
    } finally {
      setBusy(false);
    }
  };
  const copy = async () => {
    if (!code) return;
    try {
      await clip.write(code.code);
      toast.ok(t("ui.copied"));
    } catch (e) {
      toast.err(safeUiError(e));
    }
  };
  const remove = async () => {
    if ((await confirmModal({
      title: t("twoFactor.remove"),
      message: t("twoFactor.removeAsk", { name: profile.name }),
      danger: true,
    })) !== true) return;
    try {
      await twoFactorRemove(profile.id);
      setCode(null);
    } catch (e) {
      toast.err(safeUiError(e));
    }
  };

  const left = code ? Math.max(0, Math.ceil((code.until - now) / 1000)) : 0;
  const late = left <= LAST_SECONDS;
  const half = code ? Math.ceil(code.code.length / 2) : 0;

  return (
    <DialogModal
      open
      onClose={close}
      title={t("twoFactor.title", { name: profile.name })}
      confirmLabel={code ? t("common.copy") : t("common.save")}
      onConfirm={code ? copy : save}
      isLoading={busy}
      isDisabled={code === undefined || busy || (!code && !input.trim())}
      cancelLabel={t("common.close")}
      onCancel={close}
    >
      <div className="flex min-h-[148px] w-[420px] max-w-full flex-col justify-center gap-3 py-4">
        {code && (
          <>
            <div className="flex items-center justify-between gap-4 rounded-12 bg-bg-weak-50 px-4 py-3.5">
              <button
                type="button"
                onClick={copy}
                aria-label={t("twoFactor.copyCode", { code: code.code })}
                className={cn(
                  "mono cursor-pointer rounded-8 border-0 bg-transparent p-0 text-title-h4 tabular-nums tracking-wider transition-colors",
                  late ? "text-warning-base" : "text-text-strong-950",
                )}
              >
                {code.code.slice(0, half)} {code.code.slice(half)}
              </button>
              <div
                className="relative grid size-12 shrink-0 place-items-center"
                role="timer"
                aria-label={t("twoFactor.secondsLeft", { n: left })}
              >
                <svg viewBox="0 0 48 48" className="absolute inset-0 -rotate-90" aria-hidden="true">
                  <circle cx="24" cy="24" r={RADIUS} fill="none" strokeWidth="4" className="stroke-stroke-soft-200" />
                  <circle
                    cx="24" cy="24" r={RADIUS} fill="none" strokeWidth="4" strokeLinecap="round"
                    strokeDasharray={AROUND}
                    strokeDashoffset={AROUND * (1 - left / code.period)}
                    className={cn(
                      "transition-[stroke-dashoffset] duration-1000 ease-linear motion-reduce:transition-none",
                      late ? "stroke-warning-base" : "stroke-primary-base",
                    )}
                  />
                </svg>
                <span className="text-label-xs tabular-nums text-text-sub-600">{left}</span>
              </div>
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="min-w-0 truncate text-paragraph-xs text-text-sub-600" title={code.label}>{code.label}</span>
              <Button variant="error" mode="ghost" size="2xsmall" onClick={remove}>{t("twoFactor.remove")}</Button>
            </div>
            <p className="m-0 text-paragraph-xs text-text-sub-600">{t("twoFactor.automationHint", { name: "{{2fa_code}}" })}</p>
          </>
        )}
        {code === null && (
          <>
            <Input
              autoFocus
              label={t("twoFactor.secret")}
              inputSize="small"
              autoComplete="off"
              spellCheck={false}
              placeholder={KEY_EXAMPLE}
              value={input}
              error={error || undefined}
              onChange={(e) => { setInput(e.target.value); setError(""); }}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); void save(); } }}
            />
            <p className="m-0 text-paragraph-xs text-text-sub-600">{t("twoFactor.secretHelp")}</p>
            <p className="m-0 text-paragraph-xs text-text-sub-600">{t("twoFactor.kept")}</p>
          </>
        )}
      </div>
    </DialogModal>
  );
}
