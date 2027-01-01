import { useEffect, useRef, useState } from "react";
import { Button, cn } from "@proxyshard/shardx-ui-kit";
import { PlayIcon, StopIcon } from "../../shared/icons";
import { EmptyState } from "../../shared/ui/EmptyState";
import { pollWhileVisible } from "../../shared/lib/visiblePoll";
import { toast } from "../../shared/model/toast";
import { useT } from "../../shared/i18n";
import {
  profileLiveView,
  profileShowWindow,
  useProfile,
  useRunningCount,
  useVisibleProfiles,
  type LiveView,
  type ProfileMeta,
} from "../../entities/profile";
import { RunTime } from "../ProfileTable/ProfileRow";

const REFRESH_MS = 2_000;

/// What a running browser shows, refreshed while somebody can see the tile.
function Tile({ profile }: { profile: ProfileMeta }) {
  const t = useT();
  const since = useProfile((s) => s.running[profile.id]);
  const startStop = useProfile((s) => s.startStop);
  const box = useRef<HTMLDivElement>(null);
  const [picture, setPicture] = useState<string | null>(null);
  const [state, setState] = useState<LiveView["state"] | null>(null);

  useEffect(() => {
    let over = false;
    let busy = false;
    let seen: string | null = null;
    const refresh = async () => {
      const at = box.current?.getBoundingClientRect();
      // A slow window must not pile up calls, and a tile out of sight needs no picture.
      if (busy || !at || at.bottom < 0 || at.top > window.innerHeight) return;
      busy = true;
      try {
        const view = await profileLiveView(profile.id, seen);
        if (over) return;
        if (view.state === "picture") {
          seen = view.stamp;
          setPicture(view.url);
        }
        setState(view.state);
      } catch {
        if (!over) setState("noWindow");
      } finally {
        busy = false;
      }
    };
    void refresh();
    const stop = pollWhileVisible(() => { void refresh(); }, REFRESH_MS, null);
    return () => { over = true; stop(); };
  }, [profile.id]);

  const show = async () => {
    if (!await profileShowWindow(profile.id).catch(() => false)) toast.err(t("live.noWindowToShow"));
  };
  const note = state === "minimized" ? t("live.minimized") : state === "noWindow" ? t("live.noWindow") : null;

  return (
    <div
      ref={box}
      data-live={profile.id}
      className="animate-[fadeUp_0.2s_ease-out] overflow-hidden rounded-lg bg-bg-white-0 shadow-[var(--shadow-xs)] ring-1 ring-inset ring-stroke-soft-200"
    >
      <button
        type="button"
        onClick={() => { void show(); }}
        aria-label={[t("live.showWindowOf", { name: profile.name }), note].filter(Boolean).join(". ")}
        title={t("live.showWindow")}
        className="group relative block aspect-[8/5] w-full cursor-pointer overflow-hidden border-b border-stroke-soft-200 bg-bg-weak-50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary-base"
      >
        {picture && (
          <img
            src={picture}
            alt=""
            draggable={false}
            className={cn(
              "size-full object-cover object-top transition-[scale,opacity] duration-200 ease-out group-hover:scale-[1.02]",
              note && "opacity-30",
            )}
          />
        )}
        {(note || !picture) && (
          <span className="absolute inset-0 grid place-items-center px-3 text-center text-label-xs text-text-sub-600">
            <span className="rounded-md bg-bg-white-0 px-2 py-1 ring-1 ring-inset ring-stroke-soft-200">
              {note ?? t("live.waiting")}
            </span>
          </span>
        )}
      </button>
      <div className="flex items-center gap-2 py-2 pl-3 pr-2">
        <div className="min-w-0 flex-1">
          <div className="truncate text-label-sm text-text-strong-950" title={profile.name}>{profile.name}</div>
          <RunTime total={0} since={since} />
        </div>
        <Button
          variant="error"
          mode="lighter"
          size="xsmall"
          onlyIcon
          leftIcon={<StopIcon className="size-3.5" />}
          onClick={() => { void startStop(profile); }}
          title={t("profileTable.stop")}
          aria-label={t("profile.stopProfileNamed", { name: profile.name })}
        />
      </div>
    </div>
  );
}

/// Every running profile the filters let through, as a live picture of its window.
export function LiveWall({ onShowList }: { onShowList: () => void }) {
  const t = useT();
  const running = useProfile((s) => s.running);
  const profiles = useVisibleProfiles().filter((p) => running[p.id]);
  const runningCount = useRunningCount();

  if (profiles.length === 0) {
    return (
      <EmptyState
        card
        icon={<PlayIcon />}
        title={runningCount ? t("profileTable.noMatchingProfiles") : t("live.nothingRuns")}
        body={runningCount ? t("live.runningHidden", { n: runningCount }) : t("live.nothingRunsBody")}
        actions={
          <Button variant="neutral" mode="stroke" size="xsmall" onClick={onShowList}>{t("live.showList")}</Button>
        }
      />
    );
  }
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(250px,1fr))] gap-3">
      {profiles.map((p) => <Tile key={p.id} profile={p} />)}
    </div>
  );
}
