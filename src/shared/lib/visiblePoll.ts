// Interval polling that backs off while nobody can see the window.
//
// A launcher parked in the tray (or minimised) keeps its webview alive, and a
// 1-2 s poll keeps waking it for a UI nobody is looking at. `visibilityState`
// is "hidden" in that state, so the poll slows down (or stops, with `null`)
// and catches up with one immediate tick when the window comes back.

/// How often to poll while hidden, for polls that must keep noticing things
/// (a browser that exited) but not at UI speed.
export const HIDDEN_POLL_MS = 15_000;

/// Run `tick` every `visibleMs` while the window is visible and every
/// `hiddenMs` while hidden (`null`: not at all). Does not call `tick` once at
/// the start; the caller owns that. Returns the stop function.
export function pollWhileVisible(
  tick: () => void,
  visibleMs: number,
  hiddenMs: number | null = HIDDEN_POLL_MS,
): () => void {
  let timer: ReturnType<typeof setInterval> | undefined;
  const arm = () => {
    clearInterval(timer);
    timer = undefined;
    const ms = document.visibilityState === "hidden" ? hiddenMs : visibleMs;
    if (ms !== null) timer = setInterval(tick, ms);
  };
  const onChange = () => {
    arm();
    if (document.visibilityState !== "hidden") tick();
  };
  document.addEventListener("visibilitychange", onChange);
  arm();
  return () => {
    clearInterval(timer);
    document.removeEventListener("visibilitychange", onChange);
  };
}
