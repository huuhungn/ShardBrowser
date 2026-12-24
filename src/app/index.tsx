import React from "react";
import ReactDOM from "react-dom/client";
import { ThemeProvider } from "@proxyshard/shardx-ui-kit";
import "./styles/index.css";
import "./styles/app.css";

// The always-on-top panels are second Tauri windows on this same bundle,
// addressed by hash — a 60px strip needs no vite entry of its own.
const panelParams = new URLSearchParams(
  window.location.hash.replace(/^#\/?/, ""),
);
const panelGroup = panelParams.get("syncPanel");
const helperProfile = panelParams.get("helperPanel");

// Upstream's Google Analytics beacon is deliberately absent from this custom
// build: a fleet anti-detect launcher should not phone a third party on start.

async function bootstrap() {
  // The e2e build stubs the Tauri command layer so the UI regression suite can
  // drive real components without a backend. Loading it must happen before the
  // first render, or components fire real invokes on mount.
  if (import.meta.env.MODE === "e2e") {
    await import("../e2e-mock");
  }

  // Each window loads only its own screen: a 60px panel does not need the app.
  const screen = panelGroup
    ? await import("../widgets/SyncPanel").then(({ SyncPanel }) => <SyncPanel group={panelGroup} />)
    : helperProfile
      ? await import("../widgets/HelperPanel").then(({ HelperPanel }) => <HelperPanel profile={helperProfile} />)
      : await import("./App").then(({ App }) => <App />);

  ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
    <React.StrictMode>
      <ThemeProvider>{screen}</ThemeProvider>
    </React.StrictMode>,
  );
}

void bootstrap();
