import type { ReactNode } from "react";
import Badge from "../../../shared/ui/Badge";
import type { BadgeColor } from "../../../shared/ui/Badge";

/// What a card's header chip says. Every card reports its state in the same
/// place and the same shape, so the page can be scanned instead of read.
export type CardStatus = { tone: BadgeColor; label: string; live?: "status" | "alert" };

/// One settings card: a titled surface with an optional status chip on the right.
///
/// `id` is the jump target for the section nav; the title is focusable by
/// script so a keyboard jump lands on the card, not at the top of the page.
export function SettingsCard({
  id,
  title,
  status,
  children,
}: {
  id: string;
  title: string;
  status?: CardStatus | null;
  children: ReactNode;
}) {
  return (
    <div
      id={id}
      className="mb-3 scroll-mt-4 rounded-lg bg-bg-white-0 p-[18px] shadow-[var(--shadow-xs)] ring-1 ring-inset ring-stroke-soft-200"
    >
      <div className="mb-2 flex min-h-6 items-center justify-between gap-3">
        <h3
          id={`${id}-title`}
          tabIndex={-1}
          className="m-0 text-label-sm text-text-strong-950 outline-none focus-visible:underline"
        >
          {title}
        </h3>
        {status && (
          <Badge color={status.tone} variant="light" size="small" dot role={status.live ?? "status"}>
            {status.label}
          </Badge>
        )}
      </div>
      {children}
    </div>
  );
}
