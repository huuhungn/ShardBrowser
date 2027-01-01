import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { Button, Checkbox, DialogModal, Pagination, ProgressBar } from "@proxyshard/shardx-ui-kit";
import { DownloadIcon } from "../../../shared/icons";
import {
  profileFileImport, profileFilePreview, useProfile, type ProfileFilePreview, type ProfileFileReport,
} from "../../../entities/profile";
import { toast } from "../../../shared/lib/toast";
import { safeUiError } from "../../../shared/lib/utils";
import { useT } from "../../../shared/i18n";

const PER_PAGE = 50;
const TH = "sticky top-0 z-10 bg-bg-weak-50 px-2.5 py-1.5 text-left text-label-xs font-normal text-text-sub-600";
const TD = "border-t border-stroke-soft-200 px-2.5 py-1.5 align-top";

/// Pick a file, look at what every row would become, create the ticked ones.
export function ProfileImportDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const bulkImport = useProfile((s) => s.bulkImport);
  const reload = useProfile((s) => s.reload);

  const [file, setFile] = useState<{ path: string; preview: ProfileFilePreview } | null>(null);
  const [chosen, setChosen] = useState<Set<number>>(new Set());
  const [onlyProblems, setOnlyProblems] = useState(false);
  const [page, setPage] = useState(1);
  const [reading, setReading] = useState(false);
  const [done, setDone] = useState<number | null>(null);
  const [report, setReport] = useState<ProfileFileReport | null>(null);

  useEffect(() => {
    const off = listen<number>("profile-import", (e) => setDone((was) => (was === null ? was : e.payload)));
    return () => { void off.then((f) => f()).catch(() => {}); };
  }, []);

  const creating = done !== null;
  // Closing would not stop the profiles being made.
  const close = () => { if (!creating) onClose(); };

  const pick = async () => {
    try {
      const path = await open({
        multiple: false, directory: false, title: t("profileImport.title"),
        filters: [{ name: t("profileImport.fileFilter"), extensions: ["csv", "tsv", "txt", "xlsx"] }],
      });
      if (typeof path !== "string") return;
      setReading(true);
      const preview = await profileFilePreview(path);
      setFile({ path, preview });
      setChosen(new Set(preview.rows.filter((r) => r.ticked).map((r) => r.row)));
      setOnlyProblems(false);
      setPage(1);
    } catch (e) { toast.err(safeUiError(e)); } finally { setReading(false); }
  };

  const create = async () => {
    if (!file || !chosen.size || creating) return;
    setDone(0);
    try {
      setReport(await profileFileImport(file.path, file.preview.digest, [...chosen]));
    } catch (e) { toast.err(safeUiError(e)); } finally { setDone(null); }
    // Also after an error: the rows before it may have been created.
    void reload();
  };

  const frame = {
    open: true, onClose: close, icon: <DownloadIcon className="size-5" />,
    title: t("profileImport.title"), cancelLabel: t("common.cancel"), onCancel: close,
  };

  if (report) {
    return (
      <DialogModal {...frame} hideCancel confirmLabel={t("common.close")} onConfirm={onClose}>
        <div className="flex flex-col gap-2.5 py-4">
          <p role="status" className="m-0 text-paragraph-sm text-text-strong-950">
            {t(report.created === 1 ? "profile.importedProfileOne" : "profile.importedProfileMany", { n: report.created })}
          </p>
          {report.failed.length > 0 && (
            <>
              <p role="alert" className="m-0 text-paragraph-xs text-error-base">
                {t("profileImport.notCreated", { n: report.failed.length })}
              </p>
              <ul className="m-0 flex list-none flex-col gap-1.5 p-0 text-paragraph-xs text-text-sub-600">
                {report.failed.map((f) => (
                  <li key={f.row} className="break-words">
                    <span className="text-text-strong-950">{f.row}. {f.name}</span>: {safeUiError(f.error)}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </DialogModal>
    );
  }

  if (!file) {
    return (
      <DialogModal {...frame} confirmLabel={t("profileImport.chooseFile")} onConfirm={pick} isLoading={reading}>
        <div className="flex flex-col gap-3 py-4 text-paragraph-xs text-text-sub-600">
          <p className="m-0">{t("profileImport.about")}</p>
          <p className="m-0">{t("profileImport.columns")}</p>
          <p className="m-0">{t("profileImport.notTaken")}</p>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-stroke-soft-200 pt-3">
            <span>{t("profile.createProfilesFromExportedJsonInTheC")}</span>
            <Button
              variant="neutral" mode="stroke" size="xsmall" disabled={reading}
              onClick={() => { onClose(); void bulkImport(); }}
            >
              {t("profileImport.fromClipboard")}
            </Button>
          </div>
        </div>
      </DialogModal>
    );
  }

  const { rows, unused, by_line } = file.preview;
  const good = rows.filter((r) => !r.errors.length);
  const ready = rows.filter((r) => r.ticked);
  const allReady = ready.every((r) => chosen.has(r.row));
  const realIp = rows.filter((r) => !r.proxy && chosen.has(r.row)).length;
  const problems = rows.filter((r) => r.errors.length || r.warnings.length);
  const listed = onlyProblems ? problems : rows;
  const pages = Math.max(1, Math.ceil(listed.length / PER_PAGE));
  const toggle = (row: number) => {
    const next = new Set(chosen);
    if (!next.delete(row)) next.add(row);
    setChosen(next);
  };

  return (
    <DialogModal
      {...frame}
      subtitle={<span className="break-all">{file.path.split(/[\\/]/).pop()}</span>}
      maxWidthClassName="w-[880px] max-w-[calc(100vw-2rem)]"
      confirmLabel={t(chosen.size === 1 ? "profileImport.createOne" : "profileImport.createMany", { n: chosen.size })}
      onConfirm={create}
      // Nothing can stop the rows once they are being created.
      hideCancel={creating}
      showClose={!creating}
      isLoading={creating || reading}
      isDisabled={!chosen.size}
    >
      <div className="flex flex-col gap-2.5 py-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <Checkbox
            checked={chosen.size > 0 && allReady}
            indeterminate={chosen.size > 0 && !allReady}
            disabled={creating || !(ready.length || chosen.size)}
            label={t("proxy.selectedOfTotal", { n: chosen.size, total: good.length })}
            // A row on the real IP is only ever ticked by itself.
            onChange={() => setChosen(new Set(allReady ? [] : [...chosen, ...ready.map((r) => r.row)]))}
          />
          {problems.length > 0 && (
            <Checkbox
              checked={onlyProblems}
              label={t("profileImport.onlyProblems", { n: problems.length })}
              onChange={() => { setOnlyProblems(!onlyProblems); setPage(1); }}
            />
          )}
          <Button
            variant="neutral" mode="stroke" size="2xsmall" className="ml-auto"
            disabled={creating || reading} onClick={pick}
          >
            {t("profileImport.anotherFile")}
          </Button>
        </div>
        {unused.length > 0 && (
          <p className="m-0 break-words text-paragraph-xs text-text-sub-600">
            {t("profileImport.unused", { columns: unused.join(", ") })}
          </p>
        )}
        <div
          role="region"
          aria-label={t("profileImport.rows")}
          tabIndex={0}
          className="max-h-[calc(100vh-350px)] min-h-[140px] overflow-y-auto rounded-lg bg-bg-white-0 ring-1 ring-inset ring-stroke-soft-200"
        >
          <table className="w-full table-fixed border-collapse text-paragraph-xs text-text-sub-600">
            <thead>
              <tr>
                <th className={`${TH} w-10`}><span className="sr-only">{t("profileImport.use")}</span></th>
                <th className={`${TH} w-14`}>{t(by_line ? "profileImport.line" : "profileImport.row")}</th>
                <th className={TH}>{t("profileTable.name")}</th>
                <th className={`${TH} w-[30%]`}>{t("profileTable.proxy")}</th>
                <th className={`${TH} w-[120px]`}>{t("profileImport.signIn")}</th>
              </tr>
            </thead>
            <tbody>
              {listed.slice((page - 1) * PER_PAGE, page * PER_PAGE).map((r) => (
                <tr key={r.row} className={r.errors.length ? "bg-error-background/20" : undefined}>
                  <td className={TD}>
                    <Checkbox
                      aria-label={t("profileImport.useRow", { row: r.row, name: r.name })}
                      checked={chosen.has(r.row)}
                      disabled={creating || r.errors.length > 0}
                      onChange={() => toggle(r.row)}
                    />
                  </td>
                  <td className={`${TD} tabular-nums`}>{r.row}</td>
                  <td className={TD}>
                    <div className="truncate text-text-strong-950" title={r.name}>{r.name}</div>
                    {(r.folder || r.tags.length > 0) && (
                      <div className="truncate" title={[r.folder, ...r.tags].filter(Boolean).join(" · ")}>
                        {[r.folder, ...r.tags].filter(Boolean).join(" · ")}
                      </div>
                    )}
                    {r.notes && <div className="truncate" title={r.notes}>{r.notes}</div>}
                    {r.errors.map((e) => <div key={e} className="break-words text-error-base">{safeUiError(e)}</div>)}
                    {r.warnings.map((w) => <div key={w} className="break-words text-warning-base">{safeUiError(w)}</div>)}
                  </td>
                  <td className={`${TD} break-all`}>
                    {r.proxy ?? (r.errors.length ? "—" : t("profileImport.noProxy"))}
                  </td>
                  <td className={TD}>
                    {r.cookies > 0 && <div>{t("profileImport.cookies", { n: r.cookies })}</div>}
                    {r.two_factor && <div>{t("profileImport.twoFactor")}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {pages > 1 && (
          <div className="flex justify-center">
            <Pagination
              page={page} totalPages={pages} asLinks={false} onPageChange={setPage}
              infoLabel={(p, total) => t("profileTable.pageInfo", { p, total, n: listed.length })}
            />
          </div>
        )}
        {realIp > 0 && (
          <p className="m-0 text-right text-paragraph-xs text-warning-base">
            {t("profileImport.realIpCount", { n: realIp })}
          </p>
        )}
        {creating && (
          <div className="flex flex-col gap-1.5">
            <span role="status" className="text-paragraph-xs text-text-sub-600">
              {t("profileImport.creating", { done, total: chosen.size })}
            </span>
            <ProgressBar aria-label={t("profileImport.title")} value={done} max={chosen.size} />
          </div>
        )}
      </div>
    </DialogModal>
  );
}
