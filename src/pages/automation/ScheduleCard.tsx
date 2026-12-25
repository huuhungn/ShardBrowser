import { useMemo } from "react";
import { Button, Checkbox } from "@proxyshard/shardx-ui-kit";
import { CSSelect } from "../../shared/ui/CSSelect";
import { Field } from "../../shared/ui/Field";
import { useAutomation, type Project, type Schedule } from "../../entities/automation";
import { useProfile } from "../../entities/profile";
import { useLang, useT } from "../../shared/i18n";
import { safeUiError } from "../../shared/lib/utils";

const EVERY_DAY = [1, 2, 3, 4, 5, 6, 0];
const REPEATS = [0, 15, 30, 60, 120, 240, 360, 720];

/** When the project runs by itself. Saved with the project, not on change. */
export function ScheduleCard({ project }: { project: Project }) {
  const t = useT();
  const lang = useLang((s) => s.lang);
  const patch = useAutomation((s) => s.patchEditing);
  const last = useAutomation((s) => s.lastRuns[project.id]);
  const profiles = useProfile((s) => s.profiles);
  const schedule: Schedule = project.run.schedule ?? {
    enabled: false, profile_id: "", at: "09:00", days: [], every_minutes: 0,
  };
  const set = (change: Partial<Schedule>) =>
    patch({ run: { ...project.run, schedule: { ...schedule, ...change } } });

  const days = schedule.days.length ? schedule.days : EVERY_DAY;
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
  const toggleDay = (day: number) => {
    const next = days.includes(day) ? days.filter((d) => d !== day) : [...days, day];
    // The last day stays: no day at all would be stored as every day.
    if (next.length) set({ days: next.length === 7 ? [] : next });
  };

  return (
    <div className="flex flex-col gap-3 rounded-12 bg-bg-weak-50 px-4 py-3">
      <Checkbox
        checked={schedule.enabled}
        onChange={(e) => set({ enabled: e.target.checked })}
        label={t("automation.schedule.enable")}
      />
      {schedule.enabled && (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <div className="w-[240px]">
              <CSSelect
                title={t("automation.schedule.profile")}
                value={schedule.profile_id}
                onChange={(v) => set({ profile_id: v })}
                isSearchable={profiles.length > 8}
                options={[
                  { value: "", label: t("automation.param.pickAProfile") },
                  ...profiles.map((p) => ({ value: p.id, label: p.name })),
                  ...(schedule.profile_id && !profiles.some((p) => p.id === schedule.profile_id)
                    ? [{ value: schedule.profile_id, label: t("automation.schedule.profileGone") }]
                    : []),
                ]}
              />
            </div>
            <div className="w-[130px]">
              <Field
                label={t("automation.schedule.at")}
                type="time"
                value={schedule.at}
                onChange={(v) => set({ at: v })}
              />
            </div>
            <div className="w-[190px]">
              <CSSelect
                title={t("automation.schedule.repeat")}
                value={String(schedule.every_minutes)}
                onChange={(v) => set({ every_minutes: Number(v) })}
                options={REPEATS.map((n) => ({
                  value: String(n),
                  label:
                    n === 0 ? t("automation.schedule.once")
                    : n === 60 ? t("automation.schedule.everyHour")
                    : n < 60 ? t("automation.schedule.everyMinutes", { n })
                    : t("automation.schedule.everyHours", { n: n / 60 }),
                }))}
              />
            </div>
            <div role="group" aria-label={t("automation.schedule.days")} className="flex gap-1">
              {dayNames.map(({ day, short, long }) => (
                <Button
                  key={day}
                  variant={days.includes(day) ? "primary" : "neutral"}
                  mode={days.includes(day) ? "lighter" : "stroke"}
                  size="small"
                  aria-label={long}
                  aria-pressed={days.includes(day)}
                  onClick={() => toggleDay(day)}
                >
                  {short}
                </Button>
              ))}
            </div>
          </div>
          <p className="m-0 text-paragraph-xs text-text-soft-400">{t("automation.schedule.help")}</p>
        </>
      )}
      {last && (
        <p className="m-0 text-paragraph-xs text-text-sub-600">
          {t("automation.schedule.last", { when: new Date(last.at * 1000).toLocaleString(lang) })}{" "}
          <span className={last.ok ? "text-success-base" : "text-error-base"}>
            {last.ok ? t("automation.run.passed") : last.error ? safeUiError(last.error) : t("automation.run.failed")}
          </span>
        </p>
      )}
    </div>
  );
}
