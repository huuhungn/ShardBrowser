// The speech voices of a desktop profile. The list is that of `src-tauri/src/speech.rs`,
// whose tests compare them.
import { configClaimsMobile } from "./profile.js";

/** Chrome's network voices, the same on every desktop. */
const NETWORK_VOICES: ReadonlyArray<readonly [name: string, lang: string]> = [
  ["Google Deutsch", "de-DE"],
  ["Google US English", "en-US"],
  ["Google UK English Female", "en-GB"],
  ["Google UK English Male", "en-GB"],
  ["Google español", "es-ES"],
  ["Google español de Estados Unidos", "es-US"],
  ["Google français", "fr-FR"],
  ["Google हिन्दी", "hi-IN"],
  ["Google Bahasa Indonesia", "id-ID"],
  ["Google italiano", "it-IT"],
  ["Google 日本語", "ja-JP"],
  ["Google 한국의", "ko-KR"],
  ["Google Nederlands", "nl-NL"],
  ["Google polski", "pl-PL"],
  ["Google português do Brasil", "pt-BR"],
  ["Google русский", "ru-RU"],
  ["Google 普通话（中国大陆）", "zh-CN"],
  ["Google 粤語（香港）", "zh-HK"],
  ["Google 國語（臺灣）", "zh-TW"],
];

/**
 * Add the network voices a desktop profile lacks:
 * the engine shows pages this computer's own voices for a desktop profile without a
 * list, and can for a Windows one with a short list. The voices Windows itself has
 * come from the engine, by language, whatever the list says; a phone has Android's.
 * Mutates `config` in place.
 */
export function settleVoices(config: Record<string, unknown>): void {
  if (configClaimsMobile(config)) return;
  const list = (config["speech"] as { voices?: unknown } | null | undefined)?.voices;
  // An entry the engine cannot use is no voice.
  const voices = (Array.isArray(list) ? list : [])
    .filter((v) => typeof v?.name === "string" && typeof v?.lang === "string");
  const names = new Set(voices.map((v) => v.name));
  for (const [name, lang] of NETWORK_VOICES) {
    if (!names.has(name)) voices.push({ name, lang, local_service: false, is_default: false });
  }
  config["speech"] = { voices };
}
