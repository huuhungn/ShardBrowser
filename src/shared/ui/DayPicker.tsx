import { useMemo } from "react";
import { Button } from "@proxyshard/shardx-ui-kit";
import { useLang } from "../i18n";

const EVERY_DAY = [1, 2, 3, 4, 5, 6, 0];

/** Days of the week a schedule runs on: 0 is Sunday, and none means every day. */
export function DayPicker({ label, value, onChange }: {
  label: string;
  value: number[];
  onChange: (days: number[]) => void;
}) {
  const lang = useLang((s) => s.lang);
  const days = value.length ? value : EVERY_DAY;
  const dayNames = useMemo(() => {
    const [short, long] = (["short", "long"] as const).map(
      (weekday) => new Intl.DateTimeFormat(lang, { weekday, timeZone: "UTC" }),
    );
    // 4 January 1970 was a Sunday, and Sunday is day 0.
    return EVERY_DAY.map((day) => {
      const date = new Date(Date.UTC(1970, 0, 4 + day));
      return { day, short: short.format(date), long: long.format(date) };
    });
  }, [lang]);
  const toggle = (day: number) => {
    const next = days.includes(day) ? days.filter((d) => d !== day) : [...days, day];
    // The last day stays: no day at all would be stored as every day.
    if (next.length) onChange(next.length === 7 ? [] : next);
  };
  return (
    <div role="group" aria-label={label} className="flex gap-1">
      {dayNames.map(({ day, short, long }) => (
        <Button
          key={day}
          variant={days.includes(day) ? "primary" : "neutral"}
          mode={days.includes(day) ? "lighter" : "stroke"}
          size="small"
          aria-label={long}
          aria-pressed={days.includes(day)}
          onClick={() => toggle(day)}
        >
          {short}
        </Button>
      ))}
    </div>
  );
}
