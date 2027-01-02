//! The speech voices of a desktop profile. The list is that of `src-tauri/src/speech.rs`,
//! whose tests compare them.

use serde_json::{json, Value};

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

/// Adds the network voices a desktop profile lacks:
/// the engine shows pages this computer's own voices for a desktop profile without a
/// list, and can for a Windows one with a short list. The voices Windows itself has
/// come from the engine, by language, whatever the list says; a phone has Android's.
pub(crate) fn settle_voices(config: &mut Value) {
    if crate::profile::config_claims_mobile(config) {
        return;
    }
    let mut voices = config["speech"]["voices"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    // An entry the engine cannot use is no voice.
    voices.retain(|v| v["name"].is_string() && v["lang"].is_string());
    for (name, lang) in NETWORK_VOICES {
        if !voices.iter().any(|v| v["name"] == *name) {
            voices.push(
                json!({ "name": name, "lang": lang, "local_service": false, "is_default": false }),
            );
        }
    }
    if let Some(config) = config.as_object_mut() {
        config.insert("speech".into(), json!({ "voices": voices }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_desktop_profile_always_has_the_network_voices() {
        for speech in [
            json!(null),
            json!("x"),
            json!({ "voices": [] }),
            json!({ "voices": ["x", {}, { "name": "x" }] }),
        ] {
            let mut config = json!({ "navigator": { "platform": "Windows" }, "speech": speech });
            settle_voices(&mut config);
            assert_eq!(config["speech"]["voices"].as_array().unwrap().len(), 19);
        }
        let own = json!([
            { "name": "Samantha", "lang": "en-US", "local_service": true, "is_default": true },
            { "name": "Google polski", "lang": "pl-PL", "local_service": false, "is_default": false },
        ]);
        let mut config = json!({ "speech": { "voices": own } });
        settle_voices(&mut config);
        let voices = config["speech"]["voices"].as_array().unwrap();
        assert_eq!(voices.len(), 20);
        assert_eq!(voices[..2], own.as_array().unwrap()[..]);
    }

    /// The engine is missing here: the launch fails after it wrote the file for it.
    #[tokio::test]
    async fn a_launch_hands_the_engine_a_name_and_the_voices() {
        let root = std::env::temp_dir().join(format!("shardx-voices-{:x}", rand::random::<u64>()));
        let runtime = crate::runtime::Runtime::new(Some(root.clone()), None, None).unwrap();
        runtime
            .checked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let profile = crate::Profile::new(json!({ "navigator": { "platform": "Windows" } }), None);
        let launched = crate::browser::Browser::new(std::sync::Arc::new(runtime))
            .launch(profile, Default::default())
            .await;
        assert!(launched.is_err());
        let file = root.join("profiles/anonymous/fingerprint.json");
        let sent: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(sent["name"], "anonymous");
        assert_eq!(sent["speech"]["voices"].as_array().unwrap().len(), 19);
    }

    #[tokio::test]
    #[ignore = "needs SHARDX_TEST_ENGINE, the chrome.exe of an installed engine"]
    async fn a_page_sees_no_voice_of_this_computer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let engine = std::path::PathBuf::from(std::env::var("SHARDX_TEST_ENGINE").unwrap());
        let root = std::env::temp_dir().join(format!("shardx-voices-{:x}", rand::random::<u64>()));
        let cache = engine.ancestors().nth(2).unwrap().to_path_buf();
        let runtime = crate::runtime::Runtime::new(Some(cache), Some(root.clone()), None).unwrap();
        assert_eq!(runtime.binary_path(), engine);
        runtime
            .checked
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        // No voice list and no name: the engine showed the voices of this computer, and its cores.
        let profile = crate::Profile::new(
            json!({ "navigator": { "platform": "MacIntel", "hardware_concurrency": 7 }, "icu_locale": "en-US" }),
            None,
        );
        let options = crate::browser::LaunchOptions {
            headless: true,
            extra_args: vec![url],
            ..Default::default()
        };
        let mut session = crate::browser::Browser::new(std::sync::Arc::new(runtime))
            .launch(profile, options)
            .await
            .unwrap();
        let page = include_str!("../../test-data/voices.html");
        let report = async {
            loop {
                let (mut c, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                // A connection opened ahead of need sends nothing: do not wait for it.
                let read =
                    tokio::time::timeout(std::time::Duration::from_secs(2), c.read(&mut buf));
                let Ok(Ok(n)) = read.await else { continue };
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default();
                if path.starts_with("/seen/") {
                    return path.to_string();
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = c.write_all(answer.as_bytes()).await;
            }
        };
        let seen = tokio::time::timeout(std::time::Duration::from_secs(90), report).await;
        let _ = session.stop().await;
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(seen.expect("a report from the page"), "/seen/7/19/");
    }

    #[test]
    fn a_phone_is_left_to_the_engine() {
        let phone = json!({ "client_hints": { "mobile": true } });
        let mut config = phone.clone();
        settle_voices(&mut config);
        assert_eq!(config, phone);
    }
}
