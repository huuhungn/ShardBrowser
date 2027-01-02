import { useEffect, useMemo, useState } from "react";
import { DialogModal, Select } from "@proxyshard/shardx-ui-kit";
import { Field } from "../../../shared/ui/Field";
import { NumField } from "../../../shared/ui/NumField";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { toast } from "../../../shared/model/toast";
import { psSignatures } from "../../../entities/proxyshard";
import type { ProxyEntry } from "../../../entities/proxy";
import { proxySave, useProxy } from "../../../entities/proxy";
import { psActive, psSignatureSet } from "../../../entities/proxyshard";
import { useT } from "../../../shared/i18n";
import { safeUiError } from "../../../shared/lib/utils";

export function ProxyEditor({ initial, onClose, onSaved }: {
  initial: ProxyEntry;
  onClose: () => void;
  /** Hands back the saved entry, id included — the caller may want to bind it. */
  onSaved?: (p: ProxyEntry) => void;
}) {
  const t = useT();
  const [p, setP] = useState<ProxyEntry>(initial);
  const proxies = useProxy((s) => s.proxies);
  const first = proxies.find((x) => x.id === p.via);
  // Only two in a row: a proxy others go through first cannot go through another.
  const behind = p.id ? proxies.filter((x) => x.via === p.id).length : 0;
  const firsts = proxies.filter((x) => x.id === p.via || (x.id !== p.id && !x.via));
  // DC/ISP proxies imported from a ProxyShard order carry the order id in
  // notes — enables editing their p0f OS signature here.
  const orderId = useMemo(() => {
    const m = initial.notes.match(/ProxyShard order (\d+)/);
    return m ? Number(m[1]) : null;
  }, [initial.notes]);
  const [sig, setSig] = useState("");
  const [curSig, setCurSig] = useState("");
  // Pull the IP's currently-set p0f signature from the order's active list.
  useEffect(() => {
    if (!orderId) return;
    psActive(orderId)
      .then((r) => {
        const found = (r.data ?? []).find((d: any) => d.ip === initial.host);
        const s = found?.signature ?? "";
        setSig(s);
        setCurSig(s);
      })
      .catch(() => {});
  }, [orderId]);
  const save = async () => {
    if (!p.host.trim()) { toast.err(t("proxy.aProxyNeedsAHost")); return; }
    try {
      const saved = await proxySave(p);
      // Apply the p0f signature only when it changed to a non-empty value.
      if (orderId && sig && sig !== curSig) {
        try {
          await psSignatureSet(orderId, [{ ip: p.host, signature: sig }]);
          toast.ok(t("proxy.p0fSetTo", { sig }));
        } catch (e) { toast.err("p0f: " + safeUiError(e)); }
      }
      toast.ok(initial.id ? t("proxy.proxySaved") : t("proxy.proxyAdded"));
      onSaved?.(saved);
      onClose();
    } catch (e) { toast.err(safeUiError(e)); }
  };
  return (
    <DialogModal
      open
      onClose={onClose}
      title={initial.id ? t("proxy.editProxy") : t("proxy.newProxy")}
      confirmLabel={t("common.save")}
      onConfirm={save}
      cancelLabel={t("common.cancel")}
      onCancel={onClose}
    >
      <div className="flex flex-col gap-3 py-4">
        <Field
          label={t("common.name")}
          value={p.name}
          onChange={(v: string) => setP({ ...p, name: v })}
          placeholder={p.host ? `${p.host}:${p.port}` : t("proxy.nameExample")}
        />
        <div className="grid grid-cols-2 gap-3">
          <Select
            label={t("common.type")}
            size="small"
            value={p.kind}
            onChange={(v) => setP({ ...p, kind: v as ProxyEntry["kind"] })}
            options={[
              { value: "socks5", label: t("proxy.socks5") },
              { value: "http", label: t("proxy.http") },
              { value: "https", label: t("proxy.https") },
            ]}
          />
          <Field label={t("common.country")} value={p.country} onChange={(v: string) => setP({ ...p, country: v })} />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label={t("common.host")} value={p.host} onChange={(v: string) => setP({ ...p, host: v })} />
          <NumField label={t("common.port")} value={p.port} onChange={(v) => setP({ ...p, port: v as any })} />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label={t("common.username")} value={p.username} onChange={(v: string) => setP({ ...p, username: v })} />
          <Field label={t("common.password")} value={p.password} onChange={(v: string) => setP({ ...p, password: v })} type="password" />
        </div>
        <Select
          label={t("proxy.viaLabel")}
          size="small"
          value={p.via ?? ""}
          onChange={(v) => setP({ ...p, via: v || undefined })}
          // A chain that is already set can always be taken off.
          disabled={behind > 0 && !p.via}
          isSearchable={firsts.length > 8}
          searchPlaceholder={t("common.search")}
          noResultsLabel={t("common.noResults")}
          options={[
            { value: "", label: t("proxy.viaNone") },
            ...firsts.map((x) => ({
              value: x.id,
              label: x.name && x.name !== `${x.host}:${x.port}` ? `${x.name} (${x.host}:${x.port})` : `${x.host}:${x.port}`,
            })),
            ...(p.via && !first ? [{ value: p.via, label: t("proxy.viaDeleted") }] : []),
          ]}
          hint={behind > 0
            ? t(behind === 1 ? "proxy.viaUsedOne" : "proxy.viaUsedMany", { n: behind })
            : t("proxy.viaHint")}
          error={p.via && !first ? t("proxy.viaDeletedHint") : undefined}
        />
        {orderId && (
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-label-xs text-text-sub-600">
                {t("proxy.p0fOfOrder", { id: orderId })}
                <span className="text-text-soft-400"> · {t("proxy.current")}: {curSig || t("common.none")}</span>
              </span>
              <CSSelect value={sig} onChange={setSig} options={psSignatures(t)} placeholder={t("proxy.donTChange")} />
            </label>
            <div />
          </div>
        )}
      </div>
    </DialogModal>
  );
}
