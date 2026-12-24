import { flushSync } from "react-dom";

/// Switches the theme as a circle growing from the control that has the focus
/// (the window's centre without one). Plain switch where motion is unwanted.
export function revealTheme(apply: () => void) {
  if (!document.startViewTransition || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    apply();
    return;
  }
  const el = document.activeElement;
  const box = el && el !== document.body ? el.getBoundingClientRect() : null;
  const x = box ? box.left + box.width / 2 : innerWidth / 2;
  const y = box ? box.top + box.height / 2 : innerHeight / 2;
  const r = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  const circle = (radius: number) => "circle(" + [radius + "px", "at", x + "px", y + "px"].join(" ") + ")";
  // flushSync: the new snapshot is taken as soon as the callback returns.
  document.startViewTransition(() => flushSync(apply)).ready.then(() => {
    document.documentElement.animate(
      { clipPath: [circle(0), circle(r)] },
      { duration: 420, easing: "cubic-bezier(0.23, 1, 0.32, 1)", pseudoElement: "::view-transition-new(root)" },
    );
  }).catch(() => { /* skipped, e.g. by a hidden window: the theme did change */ });
}
