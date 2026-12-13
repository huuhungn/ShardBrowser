import { Button, Switch } from "@proxyshard/shardx-ui-kit";
import type { Settings, StartupStatus } from "../../../entities/settings";
import { useT } from "../../../shared/i18n";

/// Sign-in startup, and whether the OS actually registered it.
///
/// The switch is a request; `startup_status` is the truth. Showing both
/// stops a failed registration from looking like a working one.
export function StartupCard({
  settings,
  onChange,
  status,
  error,
  onReregister,
}: {
  settings: Settings;
  onChange: (next: Settings) => void;
  status: StartupStatus | null;
  error: string | null;
  /// Puts the entry back when the system switched it off.
  onReregister: () => void;
}) {
  const t = useT();
  const launch = settings.launch_at_login ?? false;
  const disabledByOs = !error && !!status?.configured && !status.registered;
  return (
    <div className="flex flex-col gap-3">
      <p className="m-0 text-paragraph-sm text-text-sub-600">
        {t("settings.startShardxLauncherWhenYouSignInSoIt")}
      </p>

      <Switch
        label={t("settings.startShardxLauncherWhenISignIn")}
        checked={launch}
        onChange={(checked) => onChange({ ...settings, launch_at_login: checked })}
      />
      <Switch
        label={t("settings.startInTheSystemTray")}
        checked={settings.start_minimized ?? true}
        disabled={!launch}
        onChange={(checked) => onChange({ ...settings, start_minimized: checked })}
      />

      <div
        role={error ? "alert" : "status"}
        className="flex flex-col gap-0.5 rounded-lg bg-bg-weak-50 px-3 py-2"
      >
        <strong className="text-label-xs text-text-strong-950">
          {status?.registered
            ? t("settings.startupEntryRegistered")
            : error
              ? t("settings.startupStatusUnavailable")
              : !status
                ? t("busy.checking")
                : t("settings.startupEntryNotRegistered")}
        </strong>
        <span className="text-paragraph-xs text-text-sub-600">
          {error ??
            (status?.registered
              ? t("settings.launcherAndAutomationAPIWillStartAtDes")
              : disabledByOs
                ? t("settings.startupEntryDisabledByOs")
                : t("settings.enableThisOptionAndSaveSettingsToReg"))}
        </span>
        {disabledByOs && (
          <div className="mt-1.5">
            <Button variant="neutral" mode="stroke" size="xsmall" onClick={onReregister}>
              {t("settings.startupReregister")}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
