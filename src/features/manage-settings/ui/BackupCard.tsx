import { useEffect, useState, type ReactNode } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Button } from "@proxyshard/shardx-ui-kit";
import { FolderIcon } from "../../../shared/icons";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { DayPicker } from "../../../shared/ui/DayPicker";
import { Field } from "../../../shared/ui/Field";
import { useStoreChanged } from "../../../shared/hooks/useStoreChanged";
import { toast } from "../../../shared/model/toast";
import { passphraseModal } from "../../../shared/model/passphrase";
import { safeUiError } from "../../../shared/lib/utils";
import { useLang, useT } from "../../../shared/i18n";
import { profileBackupInspect, profileBackupRestoreNew } from "../../../entities/profile";
import {
  backupScheduleGet, backupScheduleRunNow, backupScheduleSet,
  type BackupSchedule,
} from "../../../entities/settings";
import { SettingsCard, type CardStatus } from "./SettingsCard";

const KEEPS = [1, 3, 7, 14, 30, 60];
const SHOWN_FAILURES = 5;

type Draft = Pick<BackupSchedule, "folder" | "at" | "days" | "keep"> & { passphrase: string | null };

const draftOf = (s: BackupSchedule): Draft =>
  ({ folder: s.folder, at: s.at, days: s.days, keep: s.keep, passphrase: null });

/** Encrypted backups of every profile, made by themselves, and the way back. */
export function BackupCard() {
  const t = useT();
  const lang = useLang((s) => s.lang);
  const [saved, setSaved] = useState<BackupSchedule | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const show = (s: BackupSchedule) => { setSaved(s); setLoadError(null); };
  const refresh = () =>
    backupScheduleGet().then((s) => {
      show(s);
      // What is being typed stays.
      setDraft((d) => d ?? draftOf(s));
    }).catch((e) => setLoadError(safeUiError(e)));
  useEffect(() => { void refresh(); }, []);
  useStoreChanged(() => { void refresh(); });

  /** Runs one action at a time and says what went wrong with it. */
  const act = async (work: () => Promise<void>) => {
    setBusy(true);
    try { await work(); }
    catch (e) { toast.err(safeUiError(e)); }
    finally { setBusy(false); }
  };

  const restore = () => act(async () => {
    const path = await open({
      multiple: false, directory: false, title: t("profile.selectAShardxBackup"),
      filters: [{ name: t("profile.shardxBackup"), extensions: ["shxbak"] }],
    });
    if (typeof path !== "string") return;
    await profileBackupInspect(path);
    const passphrase = await passphraseModal({
      title: t("profile.openBackup"),
      message: t("profile.enterThePassphraseThisBackupWasCrea"),
    });
    if (passphrase === null) return;
    const name = await profileBackupRestoreNew(path, passphrase);
    toast.ok(t("backupSchedule.restored", { name }));
  });

  const card = (status: CardStatus | null, body: ReactNode) => (
    <SettingsCard id="settings-backups" title={t("backupSchedule.title")} status={status}>
      <div className="flex flex-col gap-3">
        <p className="m-0 text-paragraph-xs text-text-sub-600">{t("backupSchedule.help")}</p>
        {body}
        <div className="flex flex-wrap items-center gap-3 border-t border-stroke-soft-200 pt-3">
          <p className="m-0 min-w-[200px] flex-1 text-paragraph-xs text-text-sub-600">
            {t("backupSchedule.restoreHelp")}
          </p>
          <Button variant="neutral" mode="stroke" size="small" disabled={busy} onClick={restore}>
            {t("backupSchedule.restoreNew")}
          </Button>
        </div>
      </div>
    </SettingsCard>
  );
  if (!saved || !draft) {
    return card(null, loadError && (
      <p role="alert" className="m-0 text-paragraph-xs text-error-base">{loadError}</p>
    ));
  }

  const set = (change: Partial<Draft>) => setDraft({ ...draft, ...change });
  const dirty = draft.passphrase !== null
    || draft.folder !== saved.folder || draft.at !== saved.at || draft.keep !== saved.keep
    || [...draft.days].sort().join() !== [...saved.days].sort().join();
  const hasPassphrase = saved.has_passphrase || draft.passphrase !== null;
  const ready = draft.folder !== "" && draft.at !== "" && hasPassphrase;

  const save = (enabled: boolean) => act(async () => {
    // Turning it off keeps what was saved, whatever is half typed.
    const next = await backupScheduleSet({ ...(enabled ? draft : draftOf(saved)), enabled });
    show(next);
    if (enabled) setDraft(draftOf(next));
    toast.ok(t(enabled ? "backupSchedule.saved" : "backupSchedule.turnedOff"));
  });
  const pickFolder = () => act(async () => {
    const folder = await open({ directory: true, title: t("backupSchedule.folder") });
    if (typeof folder === "string") set({ folder });
  });
  const pickPassphrase = () => act(async () => {
    const passphrase = await passphraseModal({
      title: t("backupSchedule.passphrase"),
      message: t("backupSchedule.passphraseHelp"),
      confirm: true,
    });
    if (passphrase !== null) set({ passphrase });
  });
  const runNow = () => act(async () => {
    await backupScheduleRunNow();
    toast.ok(t("backupSchedule.started"));
  });

  const bad = saved.problem !== null || saved.failed.length > 0;
  const status: CardStatus = !saved.enabled
    ? { tone: "gray", label: t("backupSchedule.off") }
    : bad
      ? { tone: "error", label: t("backupSchedule.attention"), live: "alert" }
      : saved.running
        ? { tone: "information", label: t("backupSchedule.running") }
        : { tone: "success", label: t("backupSchedule.on") };

  return card(status, <>
    <div className="flex flex-col gap-1.5">
      <span className="text-label-xs text-text-sub-600">{t("backupSchedule.folder")}</span>
      <div className="flex items-center gap-2">
        <span
          title={draft.folder || undefined}
          className="mono min-w-0 flex-1 truncate rounded-8 bg-bg-weak-50 px-[11px] py-[9px] text-paragraph-xs text-text-sub-600 ring-1 ring-inset ring-stroke-soft-200"
        >
          {draft.folder || t("backupSchedule.noFolder")}
        </span>
        <Button
          variant="neutral" mode="stroke" size="small" disabled={busy}
          leftIcon={<FolderIcon className="size-4" />}
          onClick={pickFolder}
        >
          {t("backupSchedule.chooseFolder")}
        </Button>
      </div>
    </div>
    <div className="flex flex-wrap items-end gap-3">
      <div className="w-[130px]">
        <Field label={t("automation.schedule.at")} type="time" value={draft.at} onChange={(at) => set({ at })} />
      </div>
      <div className="w-[190px]">
        <CSSelect
          title={t("backupSchedule.keep")}
          value={String(draft.keep)}
          onChange={(v) => set({ keep: Number(v) })}
          options={[...new Set([...KEEPS, draft.keep])].sort((a, b) => a - b).map((n) => ({
            value: String(n),
            label: t(n === 1 ? "backupSchedule.keepOne" : "backupSchedule.keepMany", { n }),
          }))}
        />
      </div>
      <DayPicker label={t("automation.schedule.days")} value={draft.days} onChange={(days) => set({ days })} />
    </div>
    <div className="flex flex-wrap items-center gap-2">
      <Button variant="neutral" mode="stroke" size="small" disabled={busy} onClick={pickPassphrase}>
        {t(hasPassphrase ? "backupSchedule.changePassphrase" : "backupSchedule.setPassphrase")}
      </Button>
      {(!saved.enabled || dirty) && (
        <Button variant="primary" mode="filled" size="small" disabled={busy || !ready} onClick={() => save(true)}>
          {t(saved.enabled ? "common.save" : "backupSchedule.turnOn")}
        </Button>
      )}
      {saved.enabled && (
        <>
          <Button
            variant="neutral" mode="stroke" size="small"
            disabled={busy || dirty || saved.running} onClick={runNow}
          >
            {t(saved.running ? "backupSchedule.running" : "backupSchedule.runNow")}
          </Button>
          <Button variant="neutral" mode="stroke" size="small" disabled={busy} onClick={() => save(false)}>
            {t("backupSchedule.turnOff")}
          </Button>
        </>
      )}
      {!ready && (
        <span className="text-paragraph-xs text-text-sub-600">{t("backupSchedule.needs")}</span>
      )}
    </div>
    <div className="flex flex-col gap-1 text-paragraph-xs text-text-sub-600">
      {saved.problem && <p role="alert" className="m-0 text-error-base">{safeUiError(saved.problem)}</p>}
      {saved.last_at !== null && (
        <p className="m-0">
          {t("backupSchedule.last", {
            when: new Date(saved.last_at * 1000).toLocaleString(lang), n: saved.backed_up,
          })}
        </p>
      )}
      {saved.waiting > 0 && <p className="m-0">{t("backupSchedule.waiting", { n: saved.waiting })}</p>}
      {saved.failed.slice(0, SHOWN_FAILURES).map((f) => (
        <p key={f.name} className="m-0 break-words text-error-base">
          {t("backupSchedule.failedOne", { name: f.name, error: safeUiError(f.error) })}
        </p>
      ))}
      {saved.failed.length > SHOWN_FAILURES && (
        <p className="m-0 text-error-base">
          {t("backupSchedule.failedMore", { n: saved.failed.length - SHOWN_FAILURES })}
        </p>
      )}
    </div>
  </>);
}
