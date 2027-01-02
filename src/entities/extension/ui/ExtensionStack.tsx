import { useExtensions } from "../lib/useExtensions";
import { loadedBy } from "../model/loaded";
import { ExtensionIcon } from "./ExtensionIcon";
import { useT } from "../../../shared/i18n";

/** What a profile loads, as a row of icons. */
export function ExtensionStack({ profile }: { profile: { folder: string; extensions: string[]; tags: string[] } }) {
  const t = useT();
  const items = useExtensions((s) => s.items);
  const on = loadedBy(items, profile);
  if (on.length === 0) return null;
  // The tags stand on the same line and need the room more.
  const shown = profile.tags.length > 0 ? 3 : 5;
  const names = t("extensions.loads", { names: on.map((e) => e.name).join(", ") });
  return (
    <span role="img" aria-label={names} title={names} className="flex shrink-0 items-center gap-1">
      {on.slice(0, shown).map((e) => <ExtensionIcon key={e.id} src={e.icon} name={e.name} small />)}
      {on.length > shown && <span className="text-[10.5px] text-text-sub-600">+{on.length - shown}</span>}
    </span>
  );
}
