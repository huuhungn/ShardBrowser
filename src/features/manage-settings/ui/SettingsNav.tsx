import { useEffect, useState } from "react";
import { cn } from "@proxyshard/shardx-ui-kit";

export type NavItem = { id: string; label: string };

/// Scrolls a card into view and moves keyboard focus to its title.
export function jumpToCard(id: string) {
  const card = document.getElementById(id);
  if (!card) return;
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  card.scrollIntoView({ behavior: calm ? "auto" : "smooth", block: "start" });
  document.getElementById(`${id}-title`)?.focus({ preventScroll: true });
}

/// Sticky row of jump links for a long page. The current card is marked as the
/// page scrolls, with `aria-current` as well as colour.
export function SettingsNav({
  items,
  label,
  onJump,
}: {
  items: NavItem[];
  label: string;
  onJump?: (id: string) => void;
}) {
  const [current, setCurrent] = useState(items[0]?.id ?? "");

  useEffect(() => {
    const first = document.getElementById(items[0]?.id ?? "");
    const scroller = first?.closest("main");
    if (!scroller) return;
    let frame = 0;
    const update = () => {
      frame = 0;
      // The last card whose top has reached the strip under the sticky nav.
      const line = scroller.getBoundingClientRect().top + 84;
      let next = items[0].id;
      for (const item of items) {
        const el = document.getElementById(item.id);
        if (el && el.getBoundingClientRect().top <= line) next = item.id;
      }
      // At the very end the short last cards can never reach the line.
      const scrollable = scroller.scrollHeight > scroller.clientHeight + 2;
      if (scrollable && scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 2) {
        next = items[items.length - 1].id;
      }
      setCurrent(next);
    };
    const onScroll = () => { if (!frame) frame = requestAnimationFrame(update); };
    update();
    scroller.addEventListener("scroll", onScroll, { passive: true });
    return () => {
      scroller.removeEventListener("scroll", onScroll);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [items]);

  return (
    <nav
      aria-label={label}
      className="sticky -top-6 z-20 -mx-7 mb-3 flex flex-wrap gap-1 border-b border-stroke-soft-200 bg-bg-weak-50 px-7 py-2"
    >
      {items.map((item) => (
        <button
          key={item.id}
          type="button"
          aria-current={current === item.id ? "location" : undefined}
          onClick={() => { setCurrent(item.id); (onJump ?? jumpToCard)(item.id); }}
          className={cn(
            "min-h-9 cursor-pointer rounded-6 border-0 px-2.5 text-label-xs transition-colors duration-150",
            "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-base",
            current === item.id
              ? "bg-primary-alpha-10 text-primary-base"
              : "bg-transparent text-text-sub-600 hover:bg-bg-white-0 hover:text-text-strong-950",
          )}
        >
          {item.label}
        </button>
      ))}
    </nav>
  );
}
