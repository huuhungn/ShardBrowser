//! A page's keyboard and mouse as Playwright drives them over CDP: `input.ts` (Keyboard, Mouse,
//! the US layout closure), `usKeyboardLayout.ts`, `macEditingCommands.ts`, `chromium/crInput.ts`
//! and `chromium/crDragDrop.ts` of patchright-core 1.61.1 (Apache-2.0, Copyright Microsoft
//! Corporation; see vendor/playwright/NOTICE).

use super::browser::Browser;
use super::eval::Target;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

/// Playwright's `Keyboard` + `Mouse` + `DragManager` state, kept per page as patchright keeps it
/// on the Page object: it carries over from one tool call to the next.
#[derive(Clone)]
pub struct State {
    x: f64,
    y: f64,
    last_button: &'static str,
    buttons: Vec<&'static str>,
    modifiers: Vec<&'static str>,
    pressed: Vec<String>,
    drag: Option<Value>,
    drag_at: (f64, f64),
}

impl Default for State {
    fn default() -> State {
        State {
            x: 0.0,
            y: 0.0,
            last_button: "none",
            buttons: Vec::new(),
            modifiers: Vec::new(),
            pressed: Vec::new(),
            drag: None,
            drag_at: (0.0, 0.0),
        }
    }
}

const MODIFIERS: [&str; 4] = ["Alt", "Control", "Meta", "Shift"];

fn modifiers_mask(m: &[&str]) -> i64 {
    [("Alt", 1), ("Control", 2), ("Meta", 4), ("Shift", 8)]
        .iter()
        .filter(|(k, _)| m.contains(k))
        .map(|(_, v)| v)
        .sum()
}

fn buttons_mask(b: &[&str]) -> i64 {
    [("left", 1), ("right", 2), ("middle", 4)]
        .iter()
        .filter(|(k, _)| b.contains(k))
        .map(|(_, v)| v)
        .sum()
}

#[derive(Clone, Debug, PartialEq)]
struct Key {
    key: String,
    key_code: i64,
    key_code_without_location: i64,
    code: String,
    text: String,
    location: i64,
    shifted: Option<Box<Key>>,
}

const KEYPAD: i64 = 3;

type Row = (
    &'static str,
    i64,
    i64,
    &'static str,
    &'static str,
    i64,
    &'static str,
    i64,
);

/// `USKeyboardLayout`: code, keyCode, keyCodeWithoutLocation, key, shiftKey, shiftKeyCode, text,
/// location (0 = none).
#[rustfmt::skip]
const LAYOUT: &[Row] = &[
    ("Escape", 27, 0, "Escape", "", 0, "", 0),
    ("F1", 112, 0, "F1", "", 0, "", 0), ("F2", 113, 0, "F2", "", 0, "", 0),
    ("F3", 114, 0, "F3", "", 0, "", 0), ("F4", 115, 0, "F4", "", 0, "", 0),
    ("F5", 116, 0, "F5", "", 0, "", 0), ("F6", 117, 0, "F6", "", 0, "", 0),
    ("F7", 118, 0, "F7", "", 0, "", 0), ("F8", 119, 0, "F8", "", 0, "", 0),
    ("F9", 120, 0, "F9", "", 0, "", 0), ("F10", 121, 0, "F10", "", 0, "", 0),
    ("F11", 122, 0, "F11", "", 0, "", 0), ("F12", 123, 0, "F12", "", 0, "", 0),
    ("Backquote", 192, 0, "`", "~", 0, "", 0),
    ("Digit1", 49, 0, "1", "!", 0, "", 0), ("Digit2", 50, 0, "2", "@", 0, "", 0),
    ("Digit3", 51, 0, "3", "#", 0, "", 0), ("Digit4", 52, 0, "4", "$", 0, "", 0),
    ("Digit5", 53, 0, "5", "%", 0, "", 0), ("Digit6", 54, 0, "6", "^", 0, "", 0),
    ("Digit7", 55, 0, "7", "&", 0, "", 0), ("Digit8", 56, 0, "8", "*", 0, "", 0),
    ("Digit9", 57, 0, "9", "(", 0, "", 0), ("Digit0", 48, 0, "0", ")", 0, "", 0),
    ("Minus", 189, 0, "-", "_", 0, "", 0), ("Equal", 187, 0, "=", "+", 0, "", 0),
    ("Backslash", 220, 0, "\\", "|", 0, "", 0), ("Backspace", 8, 0, "Backspace", "", 0, "", 0),
    ("Tab", 9, 0, "Tab", "", 0, "", 0),
    ("KeyQ", 81, 0, "q", "Q", 0, "", 0), ("KeyW", 87, 0, "w", "W", 0, "", 0),
    ("KeyE", 69, 0, "e", "E", 0, "", 0), ("KeyR", 82, 0, "r", "R", 0, "", 0),
    ("KeyT", 84, 0, "t", "T", 0, "", 0), ("KeyY", 89, 0, "y", "Y", 0, "", 0),
    ("KeyU", 85, 0, "u", "U", 0, "", 0), ("KeyI", 73, 0, "i", "I", 0, "", 0),
    ("KeyO", 79, 0, "o", "O", 0, "", 0), ("KeyP", 80, 0, "p", "P", 0, "", 0),
    ("BracketLeft", 219, 0, "[", "{", 0, "", 0), ("BracketRight", 221, 0, "]", "}", 0, "", 0),
    ("CapsLock", 20, 0, "CapsLock", "", 0, "", 0),
    ("KeyA", 65, 0, "a", "A", 0, "", 0), ("KeyS", 83, 0, "s", "S", 0, "", 0),
    ("KeyD", 68, 0, "d", "D", 0, "", 0), ("KeyF", 70, 0, "f", "F", 0, "", 0),
    ("KeyG", 71, 0, "g", "G", 0, "", 0), ("KeyH", 72, 0, "h", "H", 0, "", 0),
    ("KeyJ", 74, 0, "j", "J", 0, "", 0), ("KeyK", 75, 0, "k", "K", 0, "", 0),
    ("KeyL", 76, 0, "l", "L", 0, "", 0), ("Semicolon", 186, 0, ";", ":", 0, "", 0),
    ("Quote", 222, 0, "'", "\"", 0, "", 0), ("Enter", 13, 0, "Enter", "", 0, "\r", 0),
    ("ShiftLeft", 160, 16, "Shift", "", 0, "", 1),
    ("KeyZ", 90, 0, "z", "Z", 0, "", 0), ("KeyX", 88, 0, "x", "X", 0, "", 0),
    ("KeyC", 67, 0, "c", "C", 0, "", 0), ("KeyV", 86, 0, "v", "V", 0, "", 0),
    ("KeyB", 66, 0, "b", "B", 0, "", 0), ("KeyN", 78, 0, "n", "N", 0, "", 0),
    ("KeyM", 77, 0, "m", "M", 0, "", 0), ("Comma", 188, 0, ",", "<", 0, "", 0),
    ("Period", 190, 0, ".", ">", 0, "", 0), ("Slash", 191, 0, "/", "?", 0, "", 0),
    ("ShiftRight", 161, 16, "Shift", "", 0, "", 2),
    ("ControlLeft", 162, 17, "Control", "", 0, "", 1),
    ("MetaLeft", 91, 0, "Meta", "", 0, "", 1),
    ("AltLeft", 164, 18, "Alt", "", 0, "", 1),
    ("Space", 32, 0, " ", "", 0, "", 0),
    ("AltRight", 165, 18, "Alt", "", 0, "", 2),
    ("AltGraph", 225, 0, "AltGraph", "", 0, "", 0),
    ("MetaRight", 92, 0, "Meta", "", 0, "", 2),
    ("ContextMenu", 93, 0, "ContextMenu", "", 0, "", 0),
    ("ControlRight", 163, 17, "Control", "", 0, "", 2),
    ("PrintScreen", 44, 0, "PrintScreen", "", 0, "", 0),
    ("ScrollLock", 145, 0, "ScrollLock", "", 0, "", 0),
    ("Pause", 19, 0, "Pause", "", 0, "", 0),
    ("PageUp", 33, 0, "PageUp", "", 0, "", 0), ("PageDown", 34, 0, "PageDown", "", 0, "", 0),
    ("Insert", 45, 0, "Insert", "", 0, "", 0), ("Delete", 46, 0, "Delete", "", 0, "", 0),
    ("Home", 36, 0, "Home", "", 0, "", 0), ("End", 35, 0, "End", "", 0, "", 0),
    ("ArrowLeft", 37, 0, "ArrowLeft", "", 0, "", 0), ("ArrowUp", 38, 0, "ArrowUp", "", 0, "", 0),
    ("ArrowRight", 39, 0, "ArrowRight", "", 0, "", 0), ("ArrowDown", 40, 0, "ArrowDown", "", 0, "", 0),
    ("AudioVolumeMute", 173, 0, "AudioVolumeMute", "", 0, "", 0),
    ("AudioVolumeDown", 174, 0, "AudioVolumeDown", "", 0, "", 0),
    ("AudioVolumeUp", 175, 0, "AudioVolumeUp", "", 0, "", 0),
    ("MediaTrackNext", 176, 0, "MediaTrackNext", "", 0, "", 0),
    ("MediaTrackPrevious", 177, 0, "MediaTrackPrevious", "", 0, "", 0),
    ("MediaPlayPause", 179, 0, "MediaPlayPause", "", 0, "", 0),
    ("NumLock", 144, 0, "NumLock", "", 0, "", 0),
    ("NumpadDivide", 111, 0, "/", "", 0, "", 3),
    ("NumpadMultiply", 106, 0, "*", "", 0, "", 3),
    ("NumpadSubtract", 109, 0, "-", "", 0, "", 3),
    ("Numpad7", 36, 0, "Home", "7", 103, "", 3), ("Numpad8", 38, 0, "ArrowUp", "8", 104, "", 3),
    ("Numpad9", 33, 0, "PageUp", "9", 105, "", 3), ("Numpad4", 37, 0, "ArrowLeft", "4", 100, "", 3),
    ("Numpad5", 12, 0, "Clear", "5", 101, "", 3), ("Numpad6", 39, 0, "ArrowRight", "6", 102, "", 3),
    ("NumpadAdd", 107, 0, "+", "", 0, "", 3),
    ("Numpad1", 35, 0, "End", "1", 97, "", 3), ("Numpad2", 40, 0, "ArrowDown", "2", 98, "", 3),
    ("Numpad3", 34, 0, "PageDown", "3", 99, "", 3), ("Numpad0", 45, 0, "Insert", "0", 96, "", 3),
    ("NumpadDecimal", 46, 0, "\0", ".", 110, "", 3),
    ("NumpadEnter", 13, 0, "Enter", "", 0, "\r", 3),
];

const ALIASES: &[(&str, &[&str])] = &[
    ("ShiftLeft", &["Shift"]),
    ("ControlLeft", &["Control"]),
    ("AltLeft", &["Alt"]),
    ("MetaLeft", &["Meta"]),
    ("Enter", &["\n", "\r"]),
];

/// JavaScript's `string.length`.
fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `buildLayoutClosure(USKeyboardLayout)`.
static US_LAYOUT: LazyLock<HashMap<String, Key>> = LazyLock::new(|| {
    let mut out = HashMap::new();
    for &(code, key_code, without, key, shift_key, shift_code, text, location) in LAYOUT {
        let mut description = Key {
            key: key.to_owned(),
            key_code,
            key_code_without_location: if without != 0 { without } else { key_code },
            code: code.to_owned(),
            text: text.to_owned(),
            location,
            shifted: None,
        };
        if js_len(key) == 1 {
            description.text = description.key.clone();
        }
        let shifted = (!shift_key.is_empty()).then(|| {
            let mut s = description.clone();
            s.key = shift_key.to_owned();
            s.text = shift_key.to_owned();
            if shift_code != 0 {
                s.key_code = shift_code;
            }
            s
        });
        out.insert(
            code.to_owned(),
            Key {
                shifted: shifted.clone().map(Box::new),
                ..description.clone()
            },
        );
        if let Some((_, aliases)) = ALIASES.iter().find(|(c, _)| *c == code) {
            for alias in *aliases {
                out.insert((*alias).to_owned(), description.clone());
            }
        }
        if location != 0 {
            continue;
        }
        if js_len(&description.key) == 1 {
            out.insert(description.key.clone(), description.clone());
        }
        if let Some(s) = shifted {
            out.insert(s.key.clone(), s);
        }
    }
    out
});

/// `macEditingCommands`, read only when the browser runs on macOS.
#[rustfmt::skip]
const MAC_COMMANDS: &[(&str, &[&str])] = &[
    ("Backspace", &["deleteBackward:"]), ("Enter", &["insertNewline:"]), ("NumpadEnter", &["insertNewline:"]),
    ("Escape", &["cancelOperation:"]), ("ArrowUp", &["moveUp:"]), ("ArrowDown", &["moveDown:"]),
    ("ArrowLeft", &["moveLeft:"]), ("ArrowRight", &["moveRight:"]), ("F5", &["complete:"]),
    ("Delete", &["deleteForward:"]), ("Home", &["scrollToBeginningOfDocument:"]),
    ("End", &["scrollToEndOfDocument:"]), ("PageUp", &["scrollPageUp:"]), ("PageDown", &["scrollPageDown:"]),
    ("Shift+Backspace", &["deleteBackward:"]), ("Shift+Enter", &["insertNewline:"]),
    ("Shift+NumpadEnter", &["insertNewline:"]), ("Shift+Escape", &["cancelOperation:"]),
    ("Shift+ArrowUp", &["moveUpAndModifySelection:"]), ("Shift+ArrowDown", &["moveDownAndModifySelection:"]),
    ("Shift+ArrowLeft", &["moveLeftAndModifySelection:"]), ("Shift+ArrowRight", &["moveRightAndModifySelection:"]),
    ("Shift+F5", &["complete:"]), ("Shift+Delete", &["deleteForward:"]),
    ("Shift+Home", &["moveToBeginningOfDocumentAndModifySelection:"]),
    ("Shift+End", &["moveToEndOfDocumentAndModifySelection:"]),
    ("Shift+PageUp", &["pageUpAndModifySelection:"]), ("Shift+PageDown", &["pageDownAndModifySelection:"]),
    ("Shift+Numpad5", &["delete:"]), ("Control+Tab", &["selectNextKeyView:"]),
    ("Control+Enter", &["insertLineBreak:"]), ("Control+NumpadEnter", &["insertLineBreak:"]),
    ("Control+Quote", &["insertSingleQuoteIgnoringSubstitution:"]),
    ("Control+KeyA", &["moveToBeginningOfParagraph:"]), ("Control+KeyB", &["moveBackward:"]),
    ("Control+KeyD", &["deleteForward:"]), ("Control+KeyE", &["moveToEndOfParagraph:"]),
    ("Control+KeyF", &["moveForward:"]), ("Control+KeyH", &["deleteBackward:"]),
    ("Control+KeyK", &["deleteToEndOfParagraph:"]), ("Control+KeyL", &["centerSelectionInVisibleArea:"]),
    ("Control+KeyN", &["moveDown:"]), ("Control+KeyO", &["insertNewlineIgnoringFieldEditor:", "moveBackward:"]),
    ("Control+KeyP", &["moveUp:"]), ("Control+KeyT", &["transpose:"]), ("Control+KeyV", &["pageDown:"]),
    ("Control+KeyY", &["yank:"]), ("Control+Backspace", &["deleteBackwardByDecomposingPreviousCharacter:"]),
    ("Control+ArrowUp", &["scrollPageUp:"]), ("Control+ArrowDown", &["scrollPageDown:"]),
    ("Control+ArrowLeft", &["moveToLeftEndOfLine:"]), ("Control+ArrowRight", &["moveToRightEndOfLine:"]),
    ("Shift+Control+Enter", &["insertLineBreak:"]), ("Shift+Control+NumpadEnter", &["insertLineBreak:"]),
    ("Shift+Control+Tab", &["selectPreviousKeyView:"]),
    ("Shift+Control+Quote", &["insertDoubleQuoteIgnoringSubstitution:"]),
    ("Shift+Control+KeyA", &["moveToBeginningOfParagraphAndModifySelection:"]),
    ("Shift+Control+KeyB", &["moveBackwardAndModifySelection:"]),
    ("Shift+Control+KeyE", &["moveToEndOfParagraphAndModifySelection:"]),
    ("Shift+Control+KeyF", &["moveForwardAndModifySelection:"]),
    ("Shift+Control+KeyN", &["moveDownAndModifySelection:"]),
    ("Shift+Control+KeyP", &["moveUpAndModifySelection:"]),
    ("Shift+Control+KeyV", &["pageDownAndModifySelection:"]),
    ("Shift+Control+Backspace", &["deleteBackwardByDecomposingPreviousCharacter:"]),
    ("Shift+Control+ArrowUp", &["scrollPageUp:"]), ("Shift+Control+ArrowDown", &["scrollPageDown:"]),
    ("Shift+Control+ArrowLeft", &["moveToLeftEndOfLineAndModifySelection:"]),
    ("Shift+Control+ArrowRight", &["moveToRightEndOfLineAndModifySelection:"]),
    ("Alt+Backspace", &["deleteWordBackward:"]), ("Alt+Enter", &["insertNewlineIgnoringFieldEditor:"]),
    ("Alt+NumpadEnter", &["insertNewlineIgnoringFieldEditor:"]), ("Alt+Escape", &["complete:"]),
    ("Alt+ArrowUp", &["moveBackward:", "moveToBeginningOfParagraph:"]),
    ("Alt+ArrowDown", &["moveForward:", "moveToEndOfParagraph:"]),
    ("Alt+ArrowLeft", &["moveWordLeft:"]), ("Alt+ArrowRight", &["moveWordRight:"]),
    ("Alt+Delete", &["deleteWordForward:"]), ("Alt+PageUp", &["pageUp:"]), ("Alt+PageDown", &["pageDown:"]),
    ("Shift+Alt+Backspace", &["deleteWordBackward:"]),
    ("Shift+Alt+Enter", &["insertNewlineIgnoringFieldEditor:"]),
    ("Shift+Alt+NumpadEnter", &["insertNewlineIgnoringFieldEditor:"]), ("Shift+Alt+Escape", &["complete:"]),
    ("Shift+Alt+ArrowUp", &["moveParagraphBackwardAndModifySelection:"]),
    ("Shift+Alt+ArrowDown", &["moveParagraphForwardAndModifySelection:"]),
    ("Shift+Alt+ArrowLeft", &["moveWordLeftAndModifySelection:"]),
    ("Shift+Alt+ArrowRight", &["moveWordRightAndModifySelection:"]),
    ("Shift+Alt+Delete", &["deleteWordForward:"]), ("Shift+Alt+PageUp", &["pageUp:"]),
    ("Shift+Alt+PageDown", &["pageDown:"]), ("Control+Alt+KeyB", &["moveWordBackward:"]),
    ("Control+Alt+KeyF", &["moveWordForward:"]), ("Control+Alt+Backspace", &["deleteWordBackward:"]),
    ("Shift+Control+Alt+KeyB", &["moveWordBackwardAndModifySelection:"]),
    ("Shift+Control+Alt+KeyF", &["moveWordForwardAndModifySelection:"]),
    ("Shift+Control+Alt+Backspace", &["deleteWordBackward:"]),
    ("Meta+NumpadSubtract", &["cancel:"]), ("Meta+Backspace", &["deleteToBeginningOfLine:"]),
    ("Meta+ArrowUp", &["moveToBeginningOfDocument:"]), ("Meta+ArrowDown", &["moveToEndOfDocument:"]),
    ("Meta+ArrowLeft", &["moveToLeftEndOfLine:"]), ("Meta+ArrowRight", &["moveToRightEndOfLine:"]),
    ("Shift+Meta+NumpadSubtract", &["cancel:"]), ("Shift+Meta+Backspace", &["deleteToBeginningOfLine:"]),
    ("Shift+Meta+ArrowUp", &["moveToBeginningOfDocumentAndModifySelection:"]),
    ("Shift+Meta+ArrowDown", &["moveToEndOfDocumentAndModifySelection:"]),
    ("Shift+Meta+ArrowLeft", &["moveToLeftEndOfLineAndModifySelection:"]),
    ("Shift+Meta+ArrowRight", &["moveToRightEndOfLineAndModifySelection:"]),
    ("Meta+KeyA", &["selectAll:"]), ("Meta+KeyC", &["copy:"]), ("Meta+KeyX", &["cut:"]),
    ("Meta+KeyV", &["paste:"]), ("Meta+KeyZ", &["undo:"]), ("Shift+Meta+KeyZ", &["redo:"]),
];

/// RawKeyboardImpl `_commandsForCode` on macOS.
fn mac_commands(code: &str, modifiers: &[&str]) -> Vec<String> {
    let mut parts: Vec<&str> = ["Shift", "Control", "Alt", "Meta"]
        .into_iter()
        .filter(|m| modifiers.contains(m))
        .collect();
    parts.push(code);
    let shortcut = parts.join("+");
    MAC_COMMANDS
        .iter()
        .find(|(k, _)| *k == shortcut)
        .map(|(_, c)| *c)
        .unwrap_or_default()
        .iter()
        .filter(|c| !c.starts_with("insert"))
        .map(|c| c[..c.len() - 1].to_owned())
        .collect()
}

/// `resolveSmartModifierString`: the Node server's own platform decides.
fn smart(key: &str) -> &str {
    match key {
        "ControlOrMeta" if cfg!(target_os = "macos") => "Meta",
        "ControlOrMeta" => "Control",
        k => k,
    }
}

/// `setTimeout(ms)`: Node runs a delay over 2^31 - 1 ms after 1 ms.
async fn sleep_ms(ms: f64) {
    let ms = if ms > 2147483647.0 { 1.0 } else { ms };
    tokio::time::sleep(Duration::from_secs_f64(ms / 1000.0)).await;
}

/// patchright's `setupDragListeners`, evaluated in every frame's utility world.
const SETUP_DRAG: &str = r#"(function setupDragListeners() {
          let didStartDrag = Promise.resolve(false);
          let dragEvent = null;
          const dragListener = (event) => dragEvent = event;
          const mouseListener = () => {
            didStartDrag = new Promise((callback) => {
              window.addEventListener("dragstart", dragListener, { once: true, capture: true });
              setTimeout(() => callback(dragEvent ? !dragEvent.defaultPrevented : false), 0);
            });
          };
          window.addEventListener("mousemove", mouseListener, { once: true, capture: true });
          window.__cleanupDrag = async () => {
            const val = await didStartDrag;
            window.removeEventListener("mousemove", mouseListener, { capture: true });
            window.removeEventListener("dragstart", dragListener, { capture: true });
            delete window.__cleanupDrag;
            return val;
          };
        })()"#;

type Step<'a> = std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// A page's keyboard and mouse.
pub struct Pad<'a> {
    pub browser: &'a Browser,
    pub page: &'a str,
}

impl Pad<'_> {
    fn state(&self) -> Result<(String, State), String> {
        self.browser.with(|s| {
            s.pages
                .iter()
                .find(|p| p.target_id == self.page && !p.closed)
                .map(|p| (p.session.clone(), p.input.clone()))
                .ok_or_else(|| super::conn::CLOSED.to_owned())
        })
    }

    fn update(&self, f: impl FnOnce(&mut State)) {
        self.browser.with(|s| {
            if let Some(p) = s.pages.iter_mut().find(|p| p.target_id == self.page) {
                f(&mut p.input);
            }
        });
    }

    async fn send(&self, session: &str, method: &str, params: Value) -> Result<Value, String> {
        self.browser.conn.send(Some(session), method, params).await
    }

    /// `_keyDescriptionForString`.
    fn describe(&self, key: &str, modifiers: &[&str]) -> Result<Key, String> {
        let key = smart(key);
        let mut description = US_LAYOUT
            .get(key)
            .cloned()
            .ok_or_else(|| format!("Unknown key: \"{key}\""))?;
        if modifiers.contains(&"Shift")
            && let Some(shifted) = description.shifted.take()
        {
            description = *shifted;
        }
        if modifiers.len() > 1 || !modifiers.contains(&"Shift") && modifiers.len() == 1 {
            description.text = String::new();
        }
        Ok(description)
    }

    /// `keyboard.down(key)`.
    pub async fn down(&self, key: &str) -> Result<(), String> {
        let (session, mut st) = self.state()?;
        let d = self.describe(key, &st.modifiers)?;
        let auto_repeat = st.pressed.contains(&d.code);
        if !auto_repeat {
            st.pressed.push(d.code.clone());
        }
        if let Some(m) = MODIFIERS.iter().find(|m| **m == d.key)
            && !st.modifiers.contains(m)
        {
            st.modifiers.push(m);
        }
        let (pressed, modifiers) = (st.pressed.clone(), st.modifiers.clone());
        self.update(|s| {
            s.pressed = pressed;
            s.modifiers = modifiers.clone();
        });
        if d.code == "Escape" && self.cancel_drag(&session).await? {
            return Ok(());
        }
        let commands = if self.browser.is_mac() {
            mac_commands(&d.code, &modifiers)
        } else {
            Vec::new()
        };
        let kind = if d.text.is_empty() {
            "rawKeyDown"
        } else {
            "keyDown"
        };
        self.send(
            &session,
            "Input.dispatchKeyEvent",
            json!({
                "type": kind,
                "modifiers": modifiers_mask(&modifiers),
                "windowsVirtualKeyCode": d.key_code_without_location,
                "code": d.code,
                "commands": commands,
                "key": d.key,
                "text": d.text,
                "unmodifiedText": d.text,
                "autoRepeat": auto_repeat,
                "location": d.location,
                "isKeypad": d.location == KEYPAD,
            }),
        )
        .await?;
        Ok(())
    }

    /// `keyboard.up(key)`.
    pub async fn up(&self, key: &str) -> Result<(), String> {
        let (session, mut st) = self.state()?;
        let d = self.describe(key, &st.modifiers)?;
        st.modifiers.retain(|m| *m != d.key);
        st.pressed.retain(|c| *c != d.code);
        let (pressed, modifiers) = (st.pressed, st.modifiers);
        let mask = modifiers_mask(&modifiers);
        self.update(|s| {
            s.pressed = pressed;
            s.modifiers = modifiers;
        });
        self.send(
            &session,
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "modifiers": mask,
                "key": d.key,
                "windowsVirtualKeyCode": d.key_code_without_location,
                "code": d.code,
                "location": d.location,
            }),
        )
        .await?;
        Ok(())
    }

    /// `keyboard.press(key, { delay })`: `Control+A` holds the modifiers around the last key.
    pub async fn press(&self, key: &str, delay: Option<f64>) -> Result<(), String> {
        let mut tokens = Vec::new();
        let mut building = String::new();
        for c in key.chars() {
            if c == '+' && !building.is_empty() {
                tokens.push(std::mem::take(&mut building));
            } else {
                building.push(c);
            }
        }
        tokens.push(building);
        let (last, mods) = tokens.split_last().expect("at least one token");
        for m in mods {
            self.down(m).await?;
        }
        self.down(last).await?;
        if let Some(ms) = delay.filter(|d| *d > 0.0) {
            sleep_ms(ms).await;
        }
        self.up(last).await?;
        for m in mods.iter().rev() {
            self.up(m).await?;
        }
        Ok(())
    }

    /// `keyboard.type(text, { delay })`: a key press for what the layout knows, else
    /// `insertText`.
    pub async fn type_text(&self, text: &str, delay: Option<f64>) -> Result<(), String> {
        let delay = delay.filter(|d| *d > 0.0);
        for c in text.chars() {
            let c = c.to_string();
            if US_LAYOUT.contains_key(&c) {
                self.press(&c, delay).await?;
            } else {
                if let Some(ms) = delay {
                    sleep_ms(ms).await;
                }
                self.insert_text(&c).await?;
            }
        }
        Ok(())
    }

    /// `keyboard.insertText(text)`.
    pub async fn insert_text(&self, text: &str) -> Result<(), String> {
        let (session, _) = self.state()?;
        self.send(&session, "Input.insertText", json!({ "text": text }))
            .await?;
        Ok(())
    }

    fn mouse_event(st: &State, kind: &str, x: f64, y: f64) -> Value {
        json!({
            "type": kind,
            "button": st.last_button,
            "buttons": buttons_mask(&st.buttons),
            "x": x,
            "y": y,
            "modifiers": modifiers_mask(&st.modifiers),
            "force": if st.buttons.is_empty() { 0.0 } else { 0.5 },
        })
    }

    /// `mouse.move(x, y, { steps, forClick })`.
    pub async fn move_to(&self, x: f64, y: f64, steps: u32, for_click: bool) -> Result<(), String> {
        let (_, st) = self.state()?;
        let (from_x, from_y) = (st.x, st.y);
        self.update(|s| (s.x, s.y) = (x, y));
        let steps = steps.max(1);
        for i in 1..=steps {
            let t = f64::from(i) / f64::from(steps);
            let (mx, my) = (from_x + (x - from_x) * t, from_y + (y - from_y) * t);
            let (session, st) = self.state()?;
            let event = Self::mouse_event(&st, "mouseMoved", mx, my);
            if for_click {
                self.send(&session, "Input.dispatchMouseEvent", event)
                    .await?;
            } else {
                self.drag_move(&session, &st, mx, my, event).await?;
            }
        }
        Ok(())
    }

    /// `mouse.down({ button, clickCount })`.
    pub async fn mouse_down(&self, button: &'static str, count: u32) -> Result<(), String> {
        self.update(|s| {
            s.last_button = button;
            if !s.buttons.contains(&button) {
                s.buttons.push(button);
            }
        });
        let (session, st) = self.state()?;
        if st.drag.is_some() {
            return Ok(());
        }
        let mut event = Self::mouse_event(&st, "mousePressed", st.x, st.y);
        event["button"] = json!(button);
        event["clickCount"] = json!(count);
        self.send(&session, "Input.dispatchMouseEvent", event)
            .await?;
        Ok(())
    }

    /// `mouse.up({ button, clickCount })`.
    pub async fn mouse_up(&self, button: &'static str, count: u32) -> Result<(), String> {
        self.update(|s| {
            s.last_button = "none";
            s.buttons.retain(|b| *b != button);
        });
        let (session, st) = self.state()?;
        if let Some(data) = st.drag {
            self.send(
                &session,
                "Input.dispatchDragEvent",
                json!({ "type": "drop", "x": st.x, "y": st.y, "data": data, "modifiers": modifiers_mask(&st.modifiers) }),
            )
            .await?;
            self.update(|s| s.drag = None);
            return Ok(());
        }
        self.send(
            &session,
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "button": button,
                "buttons": buttons_mask(&st.buttons),
                "x": st.x,
                "y": st.y,
                "modifiers": modifiers_mask(&st.modifiers),
                "clickCount": count,
            }),
        )
        .await?;
        Ok(())
    }

    /// `mouse.click(x, y, { button, clickCount })` without a delay: the move, presses and
    /// releases go out together.
    pub async fn click(
        &self,
        x: f64,
        y: f64,
        button: &'static str,
        count: u32,
    ) -> Result<(), String> {
        let mut steps: Vec<Step<'_>> = vec![Box::pin(self.move_to(x, y, 1, true))];
        for cc in 1..=count {
            steps.push(Box::pin(self.mouse_down(button, cc)));
            steps.push(Box::pin(self.mouse_up(button, cc)));
        }
        for r in futures_util::future::join_all(steps).await {
            r?;
        }
        Ok(())
    }

    /// `mouse.wheel(deltaX, deltaY)` where the mouse is.
    pub async fn wheel(&self, dx: f64, dy: f64) -> Result<(), String> {
        let (session, st) = self.state()?;
        self.send(
            &session,
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": st.x, "y": st.y, "modifiers": modifiers_mask(&st.modifiers), "deltaX": dx, "deltaY": dy }),
        )
        .await?;
        Ok(())
    }

    /// DragManager `cancelDrag`.
    async fn cancel_drag(&self, session: &str) -> Result<bool, String> {
        let (_, st) = self.state()?;
        if st.drag.is_none() {
            return Ok(false);
        }
        self.send(
            session,
            "Input.dispatchDragEvent",
            json!({ "type": "dragCancel", "x": st.drag_at.0, "y": st.drag_at.1, "data": { "items": [], "dragOperationsMask": 65535 } }),
        )
        .await?;
        self.update(|s| s.drag = None);
        Ok(true)
    }

    /// DragManager `interceptDragCausedByMove`: a move with the left button down may start a
    /// drag, which Chromium then hands over as `Input.dragIntercepted`.
    async fn drag_move(
        &self,
        session: &str,
        st: &State,
        x: f64,
        y: f64,
        event: Value,
    ) -> Result<(), String> {
        self.update(|s| s.drag_at = (x, y));
        let mask = modifiers_mask(&st.modifiers);
        if let Some(data) = &st.drag {
            self.send(
                session,
                "Input.dispatchDragEvent",
                json!({ "type": "dragOver", "x": x, "y": y, "data": data, "modifiers": mask }),
            )
            .await?;
            return Ok(());
        }
        if st.last_button != "left" {
            self.send(session, "Input.dispatchMouseEvent", event)
                .await?;
            return Ok(());
        }
        let frames = self.frames();
        for frame in &frames {
            let _ = self.target(frame).evaluate(SETUP_DRAG, false).await;
        }
        self.browser.with(|s| {
            if let Some(p) = s.pages.iter_mut().find(|p| p.target_id == self.page) {
                p.drag_intercepted = None;
            }
        });
        let (conn, owned) = (self.browser.conn.clone(), session.to_owned());
        let mut disable = super::action::Defer(Some(move || {
            conn.spawn_send(
                Some(&owned),
                "Input.setInterceptDrags",
                json!({ "enabled": false }),
            )
        }));
        self.send(
            session,
            "Input.setInterceptDrags",
            json!({ "enabled": true }),
        )
        .await?;
        let moved = async {
            self.send(session, "Input.dispatchMouseEvent", event)
                .await?;
            let mut expecting = false;
            for frame in &frames {
                let r = self
                    .target(frame)
                    .evaluate("window.__cleanupDrag?.()", false)
                    .await;
                expecting |= r.is_ok_and(|v| v == Some(json!(true)));
            }
            Ok::<bool, String>(expecting)
        }
        .await;
        disable.disarm();
        self.send(
            session,
            "Input.setInterceptDrags",
            json!({ "enabled": false }),
        )
        .await?;
        if !moved? {
            return Ok(());
        }
        let data = self
            .browser
            .wait(Duration::from_secs(365 * 86400), |s| {
                s.pages
                    .iter()
                    .find(|p| p.target_id == self.page)
                    .and_then(|p| p.drag_intercepted.clone())
            })
            .await
            .ok_or_else(|| super::conn::CLOSED.to_owned())?;
        self.update(|s| s.drag = Some(data.clone()));
        self.send(
            session,
            "Input.dispatchDragEvent",
            json!({ "type": "dragEnter", "x": x, "y": y, "data": data, "modifiers": mask }),
        )
        .await?;
        Ok(())
    }

    fn frames(&self) -> Vec<String> {
        self.browser.with(|s| {
            s.pages
                .iter()
                .find(|p| p.target_id == self.page)
                .map(|p| p.frame_order().iter().map(|f| f.id.clone()).collect())
                .unwrap_or_default()
        })
    }

    fn target<'b>(&'b self, frame: &'b str) -> Target<'b> {
        Target {
            browser: self.browser,
            page: self.page,
            frame,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_build_layout_closure() {
        let get = |k: &str| US_LAYOUT.get(k).unwrap();
        let a = get("KeyA");
        assert_eq!(
            (a.key.as_str(), a.text.as_str(), a.key_code),
            ("a", "a", 65)
        );
        assert_eq!(a.shifted.as_ref().unwrap().key, "A");
        // A key by its character has no shifted form; its shifted character maps on its own.
        assert!(get("a").shifted.is_none());
        assert_eq!(get("A").code, "KeyA");
        assert_eq!(get("\n").code, "Enter");
        assert_eq!(get("\r").text, "\r");
        let shift = get("Shift");
        assert_eq!(
            (
                shift.code.as_str(),
                shift.key_code_without_location,
                shift.location
            ),
            ("ShiftLeft", 16, 1)
        );
        // Keypad keys are only reachable by code.
        assert_eq!(get("/").code, "Slash");
        assert_eq!(get("Numpad7").shifted.as_ref().unwrap().key_code, 103);
        assert!(get("Escape").text.is_empty());
        assert_eq!(get(" ").code, "Space");
        assert!(!US_LAYOUT.contains_key("NoSuchKey"));
    }

    #[test]
    fn masks_and_mac_commands() {
        assert_eq!(modifiers_mask(&["Shift", "Control"]), 10);
        assert_eq!(buttons_mask(&["right"]), 2);
        assert_eq!(mac_commands("KeyA", &["Meta"]), vec!["selectAll"]);
        assert_eq!(mac_commands("Enter", &[]), Vec::<String>::new());
        assert_eq!(mac_commands("KeyO", &["Control"]), vec!["moveBackward"]);
    }
}
