import { useExtensions } from "../lib/useExtensions";
import { loadedBy } from "../model/loaded";
import { ExtensionIcon } from "./ExtensionIcon";
import { useT } from "../../../shared/i18n";

const SHOWN = 5;

/** What a profile loads, as a row of icons. */
export function ExtensionStack({ profile }: { profile: { folder: string; extensions: string[] } }) {
  const t = useT();
  const items = useExtensions((s) => s.items);
  const on = loadedBy(items, profile);
  if (on.length === 0) return null;
  const names = t("extensions.loads", { names: on.map((e) => e.name).join(", ") });
  return (
    <span role="img" aria-label={names} title={names} className="flex shrink-0 items-center gap-1">
      {on.slice(0, SHOWN).map((e) => <ExtensionIcon key={e.id} src={e.icon} name={e.name} small />)}
      {on.length > SHOWN && <span className="text-[10.5px] text-text-sub-600">+{on.length - SHOWN}</span>}
    </span>
  );
}
