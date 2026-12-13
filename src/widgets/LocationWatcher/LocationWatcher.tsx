import { useEffect } from "react";
import { listen } from "@tauri-apps/api/event";
import { locationRecheck, locationWarningsTake } from "../../entities/profile";
import { toast } from "../../shared/model/toast";
import { t } from "../../shared/i18n";

/// A running profile's proxy can move to another country while the browser still
/// claims the old timezone and geo. The backend looks at it (every ten minutes,
/// and when this window gains focus) and queues one warning per change; this shows
/// them. It never blocks: the operator reopens the profile when it suits. Renders nothing.
export function LocationWatcher() {
  useEffect(() => {
    let disposed = false;
    let un: (() => void) | undefined;
    const show = async () => {
      try {
        for (const w of await locationWarningsTake()) {
          toast.info(t("exitGuard.locationChanged", { name: w.name, from: w.from, to: w.to }));
        }
      } catch {
        // A notice that could not be fetched is not something the operator can act on.
      }
    };
    const onFocus = () => {
      // The backend keeps its own two-minute gap per profile, so this can be eager.
      locationRecheck().then(show, () => {});
    };
    listen("location-changed", () => { void show(); }).then((fn) => {
      if (disposed) fn();
      else un = fn;
    });
    window.addEventListener("focus", onFocus);
    void show();
    return () => {
      disposed = true;
      un?.();
      window.removeEventListener("focus", onFocus);
    };
  }, []);

  return null;
}
