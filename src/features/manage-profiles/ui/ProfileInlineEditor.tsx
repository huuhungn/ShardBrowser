import { useProfile } from "../../../entities/profile";
import { InlineEditor } from "./InlineEditor";

/// Store-wired wrapper around InlineEditor used for both the "new profile" row
/// and the per-row expanded editor. Renders nothing without an active draft.
export function ProfileInlineEditor() {
  const draft = useProfile((s) => s.draft);
  const setDraft = useProfile((s) => s.setDraft);
  const proxies = useProfile((s) => s.proxies);
  const fingerprints = useProfile((s) => s.fingerprints);
  const saveDraft = useProfile((s) => s.saveDraft);
  const cancelEdit = useProfile((s) => s.cancelEdit);
  const draftError = useProfile((s) => s.draftError);
  const lastLaunch = useProfile((s) => s.profiles.find((p) => p.id === s.draft?.id)?.last_launch);
  // A new profile goes to the folder whose tab is open.
  const folder = useProfile((s) => s.draft?.id
    ? s.profiles.find((p) => p.id === s.draft?.id)?.folder ?? ""
    : s.folder === "all" ? "" : s.folder);

  if (!draft) return null;

  return (
    <InlineEditor
      draft={draft}
      setDraft={setDraft}
      proxies={proxies}
      fingerprints={fingerprints}
      onSave={saveDraft}
      onCancel={cancelEdit}
      error={draftError}
      lastLaunch={lastLaunch}
      folder={folder}
    />
  );
}
