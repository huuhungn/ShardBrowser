// The engine must honour what the launcher now writes.
//
// Two things only work if the engine reads them the way the launcher assumes:
//
//   #81  --lang=<locale>     -> the browser's OWN strings follow the profile
//   #80  speech.voices[]     -> getVoices() reports the voices the launcher wrote
//
// A unit test can prove the launcher builds the right command line; only the
// engine can prove the command line means what we think. This test launches
// the engine that is actually installed, with a fingerprint file written the
// way `launch.rs` writes one, and reads the result back over CDP.
//
// Skipped, not failed, when no engine is installed: most CI jobs have none.
// The Real WebView2 workflow has one and names it in SHARDX_TEST_ENGINE; there
// an engine that is missing or does not start is a failure.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tungstenite::{connect, Message};

/// A launched engine that cleans up after itself even when a test panics.
struct Engine {
    child: Child,
    udd: std::path::PathBuf,
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.udd);
    }
}

static FOLDERS: AtomicU32 = AtomicU32::new(0);

/// Write a fingerprint the way launch.rs does, start the engine on a free
/// debugging port, and return the websocket URL CDP listens on.
fn launch(fingerprint: Value, lang: Option<&str>) -> Option<(Engine, String)> {
    let bin = shardx_launcher_lib::runtime_binary_path_for_tests().ok()?;
    if !bin.exists() && std::env::var_os("SHARDX_TEST_ENGINE").is_none() {
        eprintln!("no engine installed; skipping");
        return None;
    }

    let udd = std::env::temp_dir().join(format!(
        "shardx-locale-it-{}-{}",
        FOLDERS.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&udd).unwrap();

    let fp_file = udd.join("fingerprint.json");
    std::fs::write(&fp_file, serde_json::to_string(&fingerprint).unwrap()).unwrap();

    // Port 0 makes the engine pick a free port and report it on stderr, which
    // avoids a race against anything else using a fixed port.
    let mut cmd = Command::new(&bin);
    cmd.arg(format!("--fingerprint-profile={}", fp_file.display()))
        .arg(format!("--user-data-dir={}", udd.display()))
        .arg("--remote-debugging-port=0")
        .arg("--window-position=-32000,-32000")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .stderr(Stdio::piped());
    if let Some(l) = lang {
        cmd.arg(format!("--lang={l}"));
    }

    let mut child = cmd.spawn().expect("start the engine");
    let stderr = child.stderr.take().unwrap();
    // Owns the process from here on, so that a failure below ends it too.
    let engine = Engine { child, udd };

    // "DevTools listening on ws://127.0.0.1:<port>/devtools/browser/<id>"
    let mut ws = None;
    let mut reader = BufReader::new(stderr);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let line = line.trim_end().to_string();
        if let Some(rest) = line.strip_prefix("DevTools listening on ") {
            ws = Some(rest.trim().to_string());
            break;
        }
        if Instant::now() > deadline {
            break;
        }
    }

    let ws = ws.expect("the engine ended before it offered DevTools");

    // Keep draining stderr for the rest of the run. Dropping the pipe here
    // leaves the engine writing into a closed handle, which stalls the helper
    // processes -- including the one that enumerates the speech voices.
    std::thread::spawn(move || for _ in reader.lines().map_while(Result::ok) {});

    Some((engine, ws))
}

/// Evaluate an expression in a fresh tab and return the JSON result.
fn eval(ws_url: &str, expression: &str) -> Value {
    let (mut sock, _) = connect(ws_url).expect("connect to the engine");
    if let tungstenite::stream::MaybeTlsStream::Plain(stream) = sock.get_ref() {
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
    }

    // Target.createTarget + attach gives a page to run in; the browser-level
    // endpoint cannot evaluate page script on its own.
    let send = |sock: &mut tungstenite::WebSocket<_>, id: u64, method: &str, params: Value| {
        sock.send(Message::Text(
            json!({ "id": id, "method": method, "params": params }).to_string(),
        ))
        .unwrap();
    };
    let recv_id = |sock: &mut tungstenite::WebSocket<_>, want: u64| -> Value {
        loop {
            if let Message::Text(t) = sock.read().expect("an answer from the engine") {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["id"] == json!(want) {
                    return v;
                }
            }
        }
    };

    send(
        &mut sock,
        1,
        "Target.createTarget",
        // Speech synthesis is not guaranteed on about:blank; a real origin is
        // where a page would read the voice list anyway.
        json!({ "url": "https://example.com" }),
    );
    let target_id = recv_id(&mut sock, 1)["result"]["targetId"]
        .as_str()
        .unwrap()
        .to_string();

    send(
        &mut sock,
        2,
        "Target.attachToTarget",
        json!({ "targetId": target_id, "flatten": true }),
    );
    let session = recv_id(&mut sock, 2)["result"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();

    // The voice list is populated as the renderer comes up, so give the page
    // the moment it needs before asking -- an empty list from a renderer that
    // is not ready yet is not evidence about the fingerprint.
    std::thread::sleep(Duration::from_secs(3));

    sock.send(Message::Text(
        json!({
            "id": 3,
            "sessionId": session,
            "method": "Runtime.evaluate",
            "params": { "expression": expression, "returnByValue": true, "awaitPromise": true }
        })
        .to_string(),
    ))
    .unwrap();

    recv_id(&mut sock, 3)["result"]["result"]["value"].clone()
}

/// A profile the way the launcher hands one to the engine. The name is not
/// decoration: without one the engine drops the whole fingerprint.
fn profile(platform: &str, locale: &str) -> Value {
    json!({
        "name": "locale test",
        "navigator": {
            "platform": platform,
            "language": locale,
            "languages": [locale],
            "accept_language": locale,
            "hardware_concurrency": CLAIMED_CORES
        },
        "icu_locale": locale
    })
}

/// An unusual count: a page that reads it saw the fingerprint, not this computer.
const CLAIMED_CORES: u64 = 7;

/// Cores, the voices a page ends up with, then every voice it saw on the way.
const CORES_AND_VOICES: &str = r#"(async () => {
    const seen = new Set();
    const read = () => speechSynthesis.getVoices()
      .map(v => [v.name, v.lang, v.localService].join('|')).sort();
    const look = () => read().forEach(v => seen.add(v));
    speechSynthesis.addEventListener('voiceschanged', look);
    look();
    // They arrive in steps.
    await new Promise(done => setTimeout(done, 3000));
    look();
    return [navigator.hardwareConcurrency, read(), [...seen].sort()];
  })()"#;

fn check_voices(platform: &str, locale: &str, speech: Option<Value>) {
    let mut cfg = profile(platform, locale);
    if let Some(speech) = speech {
        cfg["speech"] = speech;
    }
    shardx_launcher_lib::speech::settle_voices(cfg.as_object_mut().unwrap());
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let mut written: Vec<String> = cfg["speech"]["voices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let (name, lang) = (text(&v["name"]), text(&v["lang"]));
            format!("{name}|{lang}|{}", v["local_service"])
        })
        .collect();
    written.sort();
    let Some((_engine, ws)) = launch(cfg, Some(locale)) else {
        return;
    };
    let want = json!([CLAIMED_CORES, written, written]);
    // A page that is still loading loses the script, and a cold engine is slow:
    // ask again for what is missing, never for a voice that must not be there.
    let mut seen = Value::Null;
    for _ in 0..4 {
        seen = eval(&ws, CORES_AND_VOICES);
        let voices = seen[2].as_array().cloned().unwrap_or_default();
        let foreign = |v: &Value| !written.iter().any(|w| v == w);
        if seen == want || voices.iter().any(foreign) {
            break;
        }
    }
    assert_eq!(seen, want, "{platform} {locale}: what a page sees (left)");
}

#[test]
fn a_page_sees_the_voices_the_launcher_wrote() {
    let mac = json!({ "voices": [
        { "name": "Samantha", "lang": "en-US", "local_service": true, "is_default": true },
        { "name": "Google Deutsch", "lang": "de-DE", "local_service": false, "is_default": false }
    ] });
    std::thread::scope(|s| {
        s.spawn(|| {
            check_voices("Windows", "en-US", None);
            check_voices("Windows", "en-GB", None);
            // A region without voices of its own, and a language without any.
            check_voices("Windows", "es-AR", None);
            check_voices("Windows", "uk-UA", None);
            // Four voices from David on, like a computer with one voice more
            // than its English ones: the engine showed that computer's.
            let short = json!({ "voices": [
                { "name": "Google Deutsch", "lang": "de-DE", "local_service": false, "is_default": false }
            ] });
            check_voices("Windows", "en-US", Some(short));
        });
        s.spawn(|| {
            check_voices("macOS", "en-US", Some(mac));
            // Without a list these showed the voices of this computer.
            check_voices("macOS", "en-US", None);
            check_voices("Linux", "en-US", None);
        });
    });
}

#[test]
fn the_browsers_own_strings_follow_the_profile_not_the_host() {
    let Some((_engine, ws)) = launch(profile("Windows", "de-DE"), Some("de-DE")) else {
        return;
    };

    // validationMessage is rendered by the browser itself, in the UI locale.
    // German, so that an engine that ignores --lang fails on an English host.
    let message = eval(
        &ws,
        r#"(() => {
             const i = document.createElement('input');
             i.required = true;
             document.body.appendChild(i);
             i.checkValidity();
             return i.validationMessage;
           })()"#,
    );

    let msg = message.as_str().unwrap_or_default().to_string();
    assert!(
        msg.starts_with("Fülle"),
        "the browser's own strings did not follow the profile locale: {msg:?}"
    );
}
