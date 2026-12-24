import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ContextItem } from "../types";

/// Right-click context menu styled after the UI-kit dropdown surface.
export function useContextMenu() {
  const [menu, setMenu] = useState<{ x: number; y: number; items: ContextItem[] } | null>(null);
  const close = () => setMenu(null);
  // What had the focus before the menu took it, and gets it back.
  const opener = useRef<HTMLElement | null>(null);
  // Opened by Enter or Space: start on the first item, not on the menu itself.
  const byKeyboard = useRef(false);
  useEffect(() => {
    if (!menu) return;
    // Registered on the next frame: the click that opened the menu is still
    // propagating to window, and dismissing on it would close the menu
    // instantly (it never appears for a left-click trigger).
    let armed = false;
    const arm = requestAnimationFrame(() => { armed = true; });
    const dismiss = () => { if (armed) close(); };
    // The menu itself scrolls in a low window.
    const onScroll = (e: Event) => { if (!ref.current?.contains(e.target as Node)) dismiss(); };
    window.addEventListener("click", dismiss);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      cancelAnimationFrame(arm);
      window.removeEventListener("click", dismiss);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [menu]);
  const open = (e: React.MouseEvent, items: ContextItem[]) => {
    e.preventDefault();
    opener.current = document.activeElement as HTMLElement | null;
    byKeyboard.current = e.type === "click" && e.detail === 0;
    // A click made with a key has no pointer position worth using.
    const box = byKeyboard.current ? opener.current?.getBoundingClientRect() : null;
    setMenu({ x: box?.left ?? e.clientX, y: box?.bottom ?? e.clientY, items });
  };
  // Clamp menu into viewport post-layout.
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!menu || !el) return;
    const { width, height } = el.getBoundingClientRect();
    const pad = 8;
    let left = menu.x;
    let top = menu.y;
    if (left + width > window.innerWidth - pad) {
      left = Math.max(pad, window.innerWidth - width - pad);
    }
    if (top + height > window.innerHeight - pad) {
      top = Math.max(pad, window.innerHeight - height - pad);
    }
    el.style.left = `${left}px`;
    el.style.top = `${top}px`;
    (byKeyboard.current ? el.querySelector<HTMLElement>('[role="menuitem"]') ?? el : el).focus({ preventScroll: true });
  }, [menu]);
  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" || e.key === "Tab") {
      e.preventDefault();
      close();
      opener.current?.focus({ preventScroll: true });
      return;
    }
    const step = { ArrowDown: 1, ArrowUp: -1, Home: 0, End: 0 }[e.key];
    if (step === undefined) return;
    e.preventDefault();
    const items = [...e.currentTarget.querySelectorAll<HTMLElement>('[role="menuitem"]')];
    const at = items.indexOf(document.activeElement as HTMLElement);
    const to = e.key === "Home" ? 0
      : e.key === "End" || (at < 0 && step < 0) ? items.length - 1
      : (at + step + items.length) % items.length;
    items[to]?.focus();
  };
  const node = menu ? (
    <div
      ref={ref}
      role="menu"
      tabIndex={-1}
      onKeyDown={onKeyDown}
      className="fixed z-9000 max-h-[calc(100vh-16px)] min-w-[160px] overflow-y-auto outline-none rounded-12 bg-bg-white-0 p-1 shadow-[var(--shadow-md)] ring-1 ring-inset ring-stroke-soft-200"
      style={{ left: menu.x, top: menu.y }}
      onClick={(e) => e.stopPropagation()}
    >
      {menu.items.map((it, i) =>
        it.sep ? (
          <div key={i} role="separator" className="my-1 border-t border-stroke-soft-200" />
        ) : (
          <button
            key={i}
            type="button"
            role="menuitem"
            tabIndex={-1}
            // Not `disabled`: arrow keys must still reach it to read out the reason.
            aria-disabled={!!it.disabledReason}
            aria-description={it.disabledReason}
            title={it.disabledReason}
            className={`w-full rounded-8 border-0 bg-transparent px-2.5 py-2 text-left text-label-xs transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary-base ${
              it.disabledReason
                ? "cursor-not-allowed text-text-disabled-300"
                : it.danger
                  ? "cursor-pointer text-error-base hover:bg-bg-weak-50"
                  : "cursor-pointer text-text-sub-600 hover:bg-bg-weak-50 hover:text-text-strong-950"
            }`}
            onClick={() => {
              if (it.disabledReason) return;
              close();
              // Given back first, so a dialog the item opens returns here too.
              opener.current?.focus({ preventScroll: true });
              it.onClick();
            }}
          >
            {it.label}
          </button>
        ),
      )}
    </div>
  ) : null;
  return { open, node };
}
