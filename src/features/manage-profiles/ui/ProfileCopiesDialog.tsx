import { useEffect, useMemo, useState } from "react";
import { DialogModal, Input } from "@proxyshard/shardx-ui-kit";
import { CopyIcon } from "../../../shared/icons";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { useProfile, type ProfileMeta } from "../../../entities/profile";
import { proxyLastTest, testFailed, type ProxyEntry } from "../../../entities/proxy";
import { useT } from "../../../shared/i18n";

const MAX_COPIES = 100;
/// A name holds 128 characters; the rest is for the number.
const MAX_STEM = 122;

/// Entries with one key leave from one exit; `exit_key` in proxy.rs. The
/// password counts: with some providers it picks the exit.
const exitKey = (p: ProxyEntry) => JSON.stringify([p.host.toLowerCase(), p.port, p.username, p.password]);

/// Store-gated dialog that copies one profile many times. Renders nothing while closed.
export function ProfileCopies() {
  const source = useProfile((s) => s.copiesOf);
  return source && <ProfileCopiesDialog key={source.id} source={source} />;
}

function ProfileCopiesDialog({ source }: { source: ProfileMeta }) {
  const t = useT();
  const profiles = useProfile((s) => s.profiles);
  const proxies = useProfile((s) => s.proxies);
  const cloneMany = useProfile((s) => s.cloneMany);
  const setCopiesOf = useProfile((s) => s.setCopiesOf);

  // As the new-profile picks: a proxy whose latest test failed is not offered.
  const [failed, setFailed] = useState<Set<string>>(new Set());
  useEffect(() => {
    let live = true;
    void Promise.all(proxies.map(async (p) => {
      const snap = await proxyLastTest(p.id).catch(() => null);
      return snap && testFailed(snap) ? p.id : "";
    })).then((ids) => { if (live) setFailed(new Set(ids)); });
    return () => { live = false; };
  }, [proxies]);
  const unused = useMemo(() => {
    const bound = new Set(profiles.map((p) => p.proxy_id));
    const taken = new Set(proxies.filter((p) => bound.has(p.id)).map(exitKey));
    return proxies.filter((p) => {
      const key = exitKey(p);
      if (failed.has(p.id) || taken.has(key)) return false;
      taken.add(key);
      return true;
    });
  }, [profiles, proxies, failed]);
  const own = proxies.find((p) => p.id === source.proxy_id);

  const [countText, setCountText] = useState("5");
  const [base, setBase] = useState(source.name);
  const [proxy, setProxy] = useState<"unused" | "none" | "same">("none");
  const [busy, setBusy] = useState(false);

  const count = Number(countText);
  const countOk = Number.isInteger(count) && count >= 1 && count <= MAX_COPIES;
  // "Shop 1", "Shop 2"… over the numbers no profile has yet.
  const names = useMemo(() => {
    const stem = [...base.trim()].slice(0, MAX_STEM).join("");
    if (!countOk || !stem) return [];
    const taken = new Set(profiles.map((p) => p.name.toLowerCase()));
    const out: string[] = [];
    for (let n = 1; out.length < count; n++) {
      const name = `${stem} ${n}`;
      if (!taken.has(name.toLowerCase())) out.push(name);
    }
    return out;
  }, [base, count, countOk, profiles]);

  const short = proxy === "unused" && countOk && unused.length < count;
  const ready = names.length > 0 && !short && !busy;
  // Closing would not stop the copies being made.
  const close = () => { if (!busy) setCopiesOf(null); };
  const run = async () => {
    if (!ready) return;
    setBusy(true);
    const made = await cloneMany(source.id, names.map((name, i) => ({
      name,
      proxy_id: proxy === "none" ? null : proxy === "same" ? source.proxy_id : unused[i].id,
    })));
    setBusy(false);
    if (made) setCopiesOf(null);
  };
  const onEnter = (e: React.KeyboardEvent) => {
    if (e.key !== "Enter") return;
    // Or the same key press lands on the button that gets the focus back.
    e.preventDefault();
    void run();
  };

  return (
    <DialogModal
      open
      onClose={close}
      icon={<CopyIcon className="size-5" />}
      title={t("profile.copies.title", { name: source.name })}
      confirmLabel={countOk ? t("profile.copies.create", { n: count }) : t("folders.create")}
      onConfirm={run}
      isLoading={busy}
      isDisabled={!ready}
      cancelLabel={t("common.cancel")}
      onCancel={close}
    >
      <div className="flex flex-col gap-3.5 py-4">
        <p className="m-0 text-paragraph-xs text-text-sub-600">{t("profile.copies.about")}</p>
        <div className="grid grid-cols-[110px_minmax(0,1fr)] items-start gap-3">
          <Input
            autoFocus
            onFocus={(e) => e.target.select()}
            label={t("profile.copies.count")}
            inputSize="small"
            type="number"
            min={1}
            max={MAX_COPIES}
            value={countText}
            error={countOk ? undefined : t("profile.copies.countInvalid", { max: MAX_COPIES })}
            onChange={(e) => setCountText(e.target.value)}
            onKeyDown={onEnter}
          />
          <Input
            label={t("proxyTable.name")}
            inputSize="small"
            value={base}
            hint={names.length > 1 ? `${names[0]} … ${names[names.length - 1]}` : names[0]}
            onChange={(e) => setBase(e.target.value)}
            onKeyDown={onEnter}
          />
        </div>
        <CSSelect
          title={t("profile.proxy")}
          value={proxy}
          onChange={setProxy}
          options={[
            { value: "none", label: t("proxy.directConnection") },
            { value: "unused", label: t("profile.copies.proxyUnused", { n: unused.length }) },
            ...(own
              ? [{ value: "same" as const, label: t("profile.copies.proxySame", { name: own.name || `${own.host}:${own.port}` }) }]
              : []),
          ]}
        />
        {short && (
          <p role="alert" className="m-0 text-paragraph-xs text-error-base">
            {t("profile.copies.proxyShort", { n: unused.length })}
          </p>
        )}
        {proxy === "unused" ? !short && (
          <p className="m-0 text-paragraph-xs text-text-sub-600">{t("profile.copies.placeFollows")}</p>
        ) : (
          <p className="m-0 rounded-8 bg-warning-background px-2.5 py-1.5 text-paragraph-xs text-text-sub-600 ring-1 ring-inset ring-warning-base/30">
            {t(proxy === "same" ? "profile.copies.ipSame" : "profile.copies.ipOwn")}
          </p>
        )}
      </div>
    </DialogModal>
  );
}
