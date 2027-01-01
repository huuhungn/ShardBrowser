// The voices a profile says it has installed.
//
// Any page can read `speechSynthesis.getVoices()` without a permission, so the
// list has to fit the system and the language the profile claims. What the
// engine (checked with 159.0.8154.58) does with `speech.voices`:
//
// - no list, or an empty one: the page gets this computer's own voices;
// - a Windows profile: the local voices come from the engine's own table, by
//   `icu_locale`, and only the network voices come from the list. When that
//   makes as many voices as this computer has, from the same first one on, the
//   page gets this computer's own instead;
// - a macOS or Linux profile: the list as it is;
// - a phone: Android's own voices, without a list.
//
// So the launcher sends every desktop profile all of Chrome's network voices, far
// more than a computer usually has of its own, and writes the table's voices for
// Windows (the details of the last launch show them). The SDKs do the first.

use serde_json::{json, Map, Value};

/// The engine's table: locale, its label, and the voices in the order a page
/// sees them. The first is the default. The first locale of a language also
/// serves the regions that have no voices of their own.
const WINDOWS_VOICES: &[(&str, &str, &[&str])] = &[
    ("ar-SA", "Arabic (Saudi)", &["Naayf"]),
    ("ar-EG", "Arabic (Egypt)", &["Hoda"]),
    ("bg-BG", "Bulgarian (Bulgaria)", &["Ivan"]),
    ("ca-ES", "Catalan (Catalan)", &["Herena"]),
    ("cs-CZ", "Czech (Czech Republic)", &["Jakub"]),
    ("da-DK", "Danish (Denmark)", &["Helle"]),
    ("de-DE", "German (Germany)", &["Hedda", "Katja", "Stefan"]),
    ("de-AT", "German (Austria)", &["Michael"]),
    ("de-CH", "German (Switzerland)", &["Karsten"]),
    ("el-GR", "Greek (Greece)", &["Stefanos"]),
    (
        "en-US",
        "English (United States)",
        &["David", "Mark", "Zira"],
    ),
    ("en-AU", "English (Australia)", &["Catherine", "James"]),
    ("en-CA", "English (Canada)", &["Linda", "Richard"]),
    (
        "en-GB",
        "English (United Kingdom)",
        &["George", "Hazel", "Susan"],
    ),
    ("en-IE", "English (Ireland)", &["Sean"]),
    ("en-IN", "English (India)", &["Heera", "Ravi"]),
    ("es-ES", "Spanish (Spain)", &["Helena", "Laura", "Pablo"]),
    ("es-MX", "Spanish (Mexico)", &["Raul", "Sabina"]),
    ("fi-FI", "Finnish (Finland)", &["Heidi"]),
    ("fr-FR", "French (France)", &["Hortense", "Julie", "Paul"]),
    (
        "fr-CA",
        "French (Canada)",
        &["Caroline", "Claude", "Nathalie"],
    ),
    ("fr-CH", "French (Switzerland)", &["Guillaume"]),
    ("he-IL", "Hebrew (Israel)", &["Asaf"]),
    ("hi-IN", "Hindi (India)", &["Hemant", "Kalpana"]),
    ("hr-HR", "Croatian (Croatia)", &["Matej"]),
    ("hu-HU", "Hungarian (Hungary)", &["Szabolcs"]),
    ("id-ID", "Indonesian (Indonesia)", &["Andika"]),
    ("it-IT", "Italian (Italy)", &["Cosimo", "Elsa"]),
    ("ja-JP", "Japanese (Japan)", &["Ayumi", "Haruka", "Ichiro"]),
    ("ko-KR", "Korean (Korea)", &["Heami"]),
    ("ms-MY", "Malay (Malaysia)", &["Rizwan"]),
    ("nb-NO", "Norwegian (Bokmål)", &["Jon"]),
    ("nl-NL", "Dutch (Netherlands)", &["Frank"]),
    ("nl-BE", "Dutch (Belgium)", &["Bart"]),
    ("pl-PL", "Polish (Poland)", &["Adam", "Paulina"]),
    ("pt-BR", "Portuguese (Brazil)", &["Daniel", "Maria"]),
    ("pt-PT", "Portuguese (Portugal)", &["Helia"]),
    ("ro-RO", "Romanian (Romania)", &["Andrei"]),
    ("ru-RU", "Russian (Russia)", &["Irina", "Pavel"]),
    ("sk-SK", "Slovak (Slovakia)", &["Filip"]),
    ("sl-SI", "Slovenian (Slovenia)", &["Lado"]),
    ("sv-SE", "Swedish (Sweden)", &["Bengt"]),
    ("ta-IN", "Tamil (India)", &["Valluvar"]),
    ("th-TH", "Thai (Thailand)", &["Pattara"]),
    ("tr-TR", "Turkish (Turkey)", &["Tolga"]),
    ("vi-VN", "Vietnamese (Vietnam)", &["An"]),
    (
        "zh-CN",
        "Chinese (Simplified, PRC)",
        &["Huihui", "Kangkang", "Yaoyao"],
    ),
    (
        "zh-HK",
        "Chinese (Traditional, Hong Kong S.A.R.)",
        &["Danny", "Tracy"],
    ),
    (
        "zh-TW",
        "Chinese (Traditional, Taiwan)",
        &["Hanhan", "Yating", "Zhiwei"],
    ),
];

/// Chrome's network voices, the same on every desktop.
const NETWORK_VOICES: &[(&str, &str)] = &[
    ("Google Deutsch", "de-DE"),
    ("Google US English", "en-US"),
    ("Google UK English Female", "en-GB"),
    ("Google UK English Male", "en-GB"),
    ("Google español", "es-ES"),
    ("Google español de Estados Unidos", "es-US"),
    ("Google français", "fr-FR"),
    ("Google हिन्दी", "hi-IN"),
    ("Google Bahasa Indonesia", "id-ID"),
    ("Google italiano", "it-IT"),
    ("Google 日本語", "ja-JP"),
    ("Google 한국의", "ko-KR"),
    ("Google Nederlands", "nl-NL"),
    ("Google polski", "pl-PL"),
    ("Google português do Brasil", "pt-BR"),
    ("Google русский", "ru-RU"),
    ("Google 普通话（中国大陆）", "zh-CN"),
    ("Google 粤語（香港）", "zh-HK"),
    ("Google 國語（臺灣）", "zh-TW"),
];

fn voice(name: &str, lang: &str, local: bool, default: bool) -> Value {
    json!({ "name": name, "lang": lang, "local_service": local, "is_default": default })
}

/// The local voices of a Windows in this language; none when it has none.
fn windows_voices(locale: &str) -> Vec<Value> {
    let locale = locale.replace('_', "-").to_ascii_lowercase();
    let language = match locale.split('-').next().unwrap_or("") {
        "no" => "nb",
        language => language,
    };
    let row = WINDOWS_VOICES
        .iter()
        .find(|row| row.0.eq_ignore_ascii_case(&locale))
        .or_else(|| {
            WINDOWS_VOICES
                .iter()
                .find(|row| row.0.split('-').next() == Some(language))
        });
    let Some((lang, label, names)) = row else {
        return Vec::new();
    };
    names
        .iter()
        .enumerate()
        .map(|(i, name)| voice(&format!("Microsoft {name} - {label}"), lang, true, i == 0))
        .collect()
}

/// Give a desktop profile the voices its system and language have. Runs after
/// the language is settled.
pub fn settle_voices(cfg: &mut Map<String, Value>) {
    if crate::runtime::claims_mobile(cfg) {
        return;
    }
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
    let field = |group: &str, key: &str| text(cfg.get(group).and_then(|g| g.get(key)));
    // A fingerprint from elsewhere can name its system in one of these only.
    let system = [
        field("navigator", "platform"),
        field("client_hints", "platform"),
        field("navigator", "user_agent"),
    ]
    .into_iter()
    .find(|s| !s.is_empty())
    .unwrap_or_default()
    .to_ascii_lowercase();
    let windows = !["mac", "linux", "x11"].iter().any(|s| system.contains(s));
    let mut list = cfg
        .get("speech")
        .and_then(|s| s["voices"].as_array())
        .cloned()
        .unwrap_or_default();
    // An entry the engine cannot use is no voice.
    list.retain(|v| v["name"].is_string() && v["lang"].is_string());
    if windows {
        list.retain(|v| v["local_service"].as_bool() != Some(true));
    }
    for (name, lang) in NETWORK_VOICES {
        if !list.iter().any(|v| v["name"] == *name) {
            list.push(voice(name, lang, false, false));
        }
    }
    if windows {
        let mut local = windows_voices(&text(cfg.get("icu_locale")));
        // A real browser has one default voice.
        if !local.is_empty() {
            for v in list.iter_mut().filter_map(Value::as_object_mut) {
                v.insert("is_default".into(), Value::Bool(false));
            }
        }
        local.append(&mut list);
        list = local;
    }
    cfg.insert("speech".into(), json!({ "voices": list }));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settled(cfg: Value) -> Vec<Value> {
        let Value::Object(mut cfg) = cfg else {
            panic!("an object")
        };
        settle_voices(&mut cfg);
        cfg.get("speech")
            .map(|s| s["voices"].as_array().unwrap().clone())
            .unwrap_or_default()
    }

    fn local(voices: &[Value]) -> Vec<&str> {
        voices
            .iter()
            .filter(|v| v["local_service"] == json!(true))
            .map(|v| v["name"].as_str().unwrap())
            .collect()
    }

    /// What a bundled Windows fingerprint carries: one donor's Russian voices.
    fn donor(platform: &str, locale: &str) -> Value {
        json!({
            "navigator": { "platform": platform },
            "icu_locale": locale,
            "speech": { "voices": [
                voice("Microsoft Irina - Russian (Russia)", "ru-RU", true, true),
                voice("Google Deutsch", "de-DE", false, true),
            ] }
        })
    }

    #[test]
    fn a_windows_profile_gets_the_voices_of_its_language() {
        for (locale, first, count) in [
            ("en-US", "Microsoft David - English (United States)", 3),
            ("en-NZ", "Microsoft David - English (United States)", 3),
            ("es-MX", "Microsoft Raul - Spanish (Mexico)", 2),
            ("es-AR", "Microsoft Helena - Spanish (Spain)", 3),
            ("no-NO", "Microsoft Jon - Norwegian (Bokmål)", 1),
            ("en_gb", "Microsoft George - English (United Kingdom)", 3),
        ] {
            let voices = settled(donor("Windows", locale));
            assert_eq!(local(&voices).len(), count, "{locale}");
            assert_eq!(local(&voices)[0], first, "{locale}");
            let defaults: Vec<_> = voices.iter().filter(|v| v["is_default"] == true).collect();
            assert_eq!(defaults.len(), 1, "one default voice for {locale}");
            assert_eq!(defaults[0]["name"], first);
            // The fingerprint had one network voice; Chrome has them all.
            assert_eq!(voices.len(), count + NETWORK_VOICES.len(), "{locale}");
        }
        // Windows has no Ukrainian voice; the donor's must not stay instead.
        assert!(local(&settled(donor("Windows", "uk-UA"))).is_empty());
    }

    #[test]
    fn a_list_without_a_usable_voice_counts_as_none() {
        for platform in ["Windows", "macOS", "Linux"] {
            for speech in [json!("x"), json!({ "voices": ["x", {}, { "name": "x" }] })] {
                let mut cfg = donor(platform, "uk-UA");
                cfg["speech"] = speech;
                assert_eq!(settled(cfg).len(), NETWORK_VOICES.len(), "{platform}");
            }
        }
    }

    #[test]
    fn a_mac_or_linux_profile_keeps_its_own_voices() {
        let mut by_hint = donor("", "en-US");
        by_hint["client_hints"] = json!({ "platform": "macOS" });
        let mut by_agent = donor("", "en-US");
        by_agent["navigator"]["user_agent"] =
            json!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");
        let named = ["macOS", "MacIntel", "Linux", "X11"].map(|p| donor(p, "en-US"));
        for cfg in named.into_iter().chain([by_hint, by_agent]) {
            let before = cfg["speech"]["voices"].as_array().unwrap().clone();
            let after = settled(cfg);
            assert_eq!(after[..before.len()], before);
            // It had one of Chrome's network voices, and gets the others.
            assert_eq!(after.len(), before.len() + NETWORK_VOICES.len() - 1);
        }
    }

    /// The SDKs carry a copy: one that differs tells an SDK profile from a launcher one.
    #[test]
    fn the_sdks_send_the_same_network_voices() {
        for (file, source) in [
            ("python", include_str!("../../sdks/python/shardx/voices.py")),
            ("node", include_str!("../../sdks/node/src/voices.ts")),
            ("rust", include_str!("../../sdks/rust/src/voices.rs")),
        ] {
            let table = source.split("NETWORK_VOICES").nth(1).unwrap();
            let rows: Vec<&str> = table.lines().filter(|l| l.contains("\"Google")).collect();
            assert_eq!(rows.len(), NETWORK_VOICES.len(), "{file}");
            for (row, (name, lang)) in rows.iter().zip(NETWORK_VOICES) {
                assert!(
                    row.contains(&format!("\"{name}\", \"{lang}\"")),
                    "{file}: {row}"
                );
            }
        }
    }

    /// Without a list the engine shows the page this computer's own voices.
    #[test]
    fn a_desktop_profile_never_goes_without_a_list() {
        for platform in ["Windows", "macOS", "Linux"] {
            for speech in [json!(null), json!({}), json!({ "voices": [] }), json!("x")] {
                let voices = settled(json!({
                    "navigator": { "platform": platform }, "icu_locale": "en-US", "speech": speech
                }));
                let names = if platform == "Windows" { 3 } else { 0 };
                assert_eq!(local(&voices).len(), names, "{platform} {speech}");
                assert_eq!(voices.len(), names + NETWORK_VOICES.len());
            }
        }
    }

    #[test]
    fn a_phone_is_left_to_the_engine() {
        let phone = json!({ "client_hints": { "mobile": true }, "icu_locale": "en-US" });
        assert!(settled(phone).is_empty());
    }
}
