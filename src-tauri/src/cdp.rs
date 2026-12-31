//! A minimal CDP client: one live session per running profile.
//!
//! Not a general library. It speaks exactly what the runner needs — send a
//! command, await its reply, and let a caller wait for a named event.
//!
//! The launcher already learns a profile's websocket URL from its
//! `DevToolsActivePort` when it starts one (see `launch.rs`), so this file
//! never guesses a port or scans for one.
//!
//! One session per profile, held in a process-wide map, because two sessions
//! against one browser would each see half the replies.

use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;

/// One event off the wire.
#[derive(Clone, Debug)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
    /// The tab it came from; `None` for browser-level events.
    pub session: Option<String>,
}

/// One open tab.
#[derive(Clone, Debug)]
pub struct Tab {
    pub id: String,
    pub url: String,
    pub title: String,
}

struct Session {
    out: mpsc::UnboundedSender<Message>,
    pending: Pending,
    next_id: AtomicU64,
    /// Target session id for the page, once attached. Commands that act on a
    /// page (navigate, evaluate, click) must carry it; browser-level ones
    /// must not.
    page_session: Mutex<Option<String>>,
    /// Target id to session id for every tab attached so far, so going back to
    /// a tab reuses its session instead of opening a second one.
    tab_sessions: Mutex<HashMap<String, String>>,
    /// Every event, for callers waiting on one or recording them. Carries the
    /// params as well as the name: a recorder told only that
    /// `Network.responseReceived` fired would still have to go back and ask
    /// which request it was about, by which time the page may have moved on.
    events: broadcast::Sender<CdpEvent>,
}

impl Session {
    async fn call(&self, method: &str, params: Value, session: Option<String>) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| anyhow!(crate::errcode::code("cdp.lockPoisoned")))?
            .insert(id, tx);

        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.out
            .send(Message::Text(msg.to_string()))
            .map_err(|_| anyhow!(crate::errcode::code("cdp.connectionClosed")))?;

        // A step that hangs forever is worse than one that fails: the run
        // cannot report, retry or stop. Every call is bounded.
        match tokio::time::timeout(std::time::Duration::from_secs(120), rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(anyhow!(e)),
            Ok(Err(_)) => Err(anyhow!(crate::errcode::code("cdp.connectionClosed"))),
            Err(_) => Err(anyhow!(crate::errcode::code_with(
                "cdp.callTimedOut",
                &[("method", method)]
            ))),
        }
    }

    fn page(&self) -> Option<String> {
        self.page_session.lock().ok()?.clone()
    }

    /// Tabs a run can drive. A devtools window is a page too, but not one of
    /// them.
    async fn tabs(&self) -> Result<Vec<Tab>> {
        let targets = self
            .call("Target.getTargets", json!({}), None)
            .await
            .context(crate::errcode::code("cdp.listTargetsFailed"))?;
        let text = |t: &Value, key: &str| {
            t.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        Ok(targets
            .get("targetInfos")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
            .filter(|t| text(t, "type") == "page" && !text(t, "url").starts_with("devtools://"))
            .map(|t| Tab {
                id: text(t, "targetId"),
                url: text(t, "url"),
                title: text(t, "title"),
            })
            .collect())
    }

    /// Make a tab the one page commands go to, attaching to it if needed.
    async fn use_tab(&self, tab_id: &str) -> Result<()> {
        let known = self
            .tab_sessions
            .lock()
            .ok()
            .and_then(|m| m.get(tab_id).cloned());
        let page_session = match known {
            Some(id) => id,
            None => {
                let attached = self
                    .call(
                        "Target.attachToTarget",
                        json!({ "targetId": tab_id, "flatten": true }),
                        None,
                    )
                    .await
                    .context(crate::errcode::code("cdp.attachToPageFailed"))?;
                let id = attached
                    .get("sessionId")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
                    .context(crate::errcode::code("cdp.noSessionIdForPage"))?;
                if let Ok(mut map) = self.tab_sessions.lock() {
                    map.insert(tab_id.to_string(), id.clone());
                }
                // Page and Runtime carry the events the runner waits on.
                let _ = self.call("Page.enable", json!({}), Some(id.clone())).await;
                let _ = self
                    .call("Runtime.enable", json!({}), Some(id.clone()))
                    .await;
                id
            }
        };
        if let Ok(mut slot) = self.page_session.lock() {
            *slot = Some(page_session);
        }
        Ok(())
    }
}

fn sessions() -> &'static Mutex<HashMap<String, Arc<Session>>> {
    static S: OnceLock<Mutex<HashMap<String, Arc<Session>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get(profile_id: &str) -> Option<Arc<Session>> {
    sessions().lock().ok()?.get(profile_id).cloned()
}

pub fn is_attached(profile_id: &str) -> bool {
    sessions()
        .lock()
        .map(|s| s.contains_key(profile_id))
        .unwrap_or(false)
}

/// Open a session against an already-running profile and attach to its first
/// page. `ws_url` is the browser-level URL the launcher read from
/// `DevToolsActivePort`.
pub async fn attach(profile_id: String, ws_url: String) -> Result<()> {
    attach_with(profile_id, ws_url, |_, _| {}).await
}

/// As `attach`, plus a callback for every event that arrives. The callback
/// runs on the reader task, so it must not block.
pub async fn attach_with<E>(profile_id: String, ws_url: String, on_event: E) -> Result<()>
where
    E: Fn(String, Value) + Send + Sync + 'static,
{
    if is_attached(&profile_id) {
        return Ok(());
    }

    let (stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .with_context(|| format!("connect {ws_url}"))?;
    let (mut sink, mut source) = stream.split();

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    let (events, _) = broadcast::channel::<CdpEvent>(512);

    let session = Arc::new(Session {
        out: out_tx.clone(),
        pending: pending.clone(),
        next_id: AtomicU64::new(1),
        page_session: Mutex::new(None),
        tab_sessions: Mutex::new(HashMap::new()),
        events,
    });

    // Writer.
    tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if sink.send(m).await.is_err() {
                break;
            }
        }
    });

    // Reader: replies go to whoever is waiting, events are broadcast.
    {
        let pending = pending.clone();
        let session_for_reader = session.clone();
        let id_for_reader = profile_id.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = source.next().await {
                let text = match msg {
                    Message::Text(t) => t,
                    Message::Close(_) => break,
                    _ => continue,
                };
                let Ok(v) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };

                if let Some(id) = v.get("id").and_then(|x| x.as_u64()) {
                    let slot = pending.lock().ok().and_then(|mut p| p.remove(&id));
                    if let Some(tx) = slot {
                        let reply = match v.get("error") {
                            Some(e) => Err(e
                                .get("message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("cdp error")
                                .to_string()),
                            None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
                        };
                        let _ = tx.send(reply);
                    }
                    continue;
                }

                let Some(method) = v.get("method").and_then(|m| m.as_str()) else {
                    continue;
                };
                let params = v.get("params").cloned().unwrap_or(Value::Null);

                // A page that navigates itself, or a target that replaces the
                // one we attached to, must not leave the session pointing at a
                // page that no longer exists.
                if method == "Target.detachedFromTarget" {
                    let gone = params.get("sessionId").and_then(|s| s.as_str());
                    if let Ok(mut slot) = session_for_reader.page_session.lock() {
                        if slot.as_deref() == gone {
                            *slot = None;
                        }
                    }
                    if let Ok(mut map) = session_for_reader.tab_sessions.lock() {
                        map.retain(|_, id| Some(id.as_str()) != gone);
                    }
                }

                let _ = session_for_reader.events.send(CdpEvent {
                    method: method.to_string(),
                    params: params.clone(),
                    session: v
                        .get("sessionId")
                        .and_then(|s| s.as_str())
                        .map(str::to_string),
                });
                on_event(method.to_string(), params);
            }

            // The browser went away: drop the session so a later call fails
            // fast with "not attached" rather than timing out after two
            // minutes against a socket nobody is reading.
            if let Ok(mut map) = sessions().lock() {
                map.remove(&id_for_reader);
            }
        });
    }

    // Find the page target and attach to it. A browser that has just started
    // answers Target.getTargets before its first tab exists, so a single ask
    // races the launch and reports "no page" on a browser that is about to
    // have one. Wait for the tab rather than blaming the caller.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let page_target = loop {
        if let Some(tab) = session.tabs().await?.into_iter().next() {
            break tab.id;
        }
        if std::time::Instant::now() >= deadline {
            detach(&profile_id);
            return Err(anyhow!(crate::errcode::code("cdp.noPageToDrive")));
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    };
    session.use_tab(&page_target).await?;

    sessions()
        .lock()
        .map_err(|_| anyhow!(crate::errcode::code("cdp.lockPoisoned")))?
        .insert(profile_id, session);
    Ok(())
}

/// Drop the session. Safe to call for a profile that was never attached.
pub fn detach(profile_id: &str) {
    if let Ok(mut map) = sessions().lock() {
        map.remove(profile_id);
    }
}

/// Ask the browser at `ws_url` to close, on a connection of its own: the
/// profile's session may not exist, or belong to a run. False when the command
/// could not be sent.
pub async fn close_browser(ws_url: &str) -> bool {
    let ask = async {
        let (mut stream, _) = tokio_tungstenite::connect_async(ws_url).await.ok()?;
        let close = json!({ "id": 1, "method": "Browser.close" });
        stream.send(Message::Text(close.to_string())).await.ok()?;
        Some(stream)
    };
    let limit = std::time::Duration::from_secs(3);
    let Ok(Some(mut stream)) = tokio::time::timeout(limit, ask).await else {
        return false;
    };
    // Hung up on before it has read the command, the browser may drop it.
    let _ = tokio::time::timeout(limit, stream.next()).await;
    true
}

/// Send a command to the profile's page.
pub async fn page_call(profile_id: &str, method: &str, params: Value) -> Result<Value> {
    let session = get(profile_id).context(crate::errcode::code("cdp.profileNotAttached"))?;
    // Without a tab the command would go to the browser, which answers with a
    // confusing "wasn't found".
    let page = session
        .page()
        .context(crate::errcode::code("cdp.tabClosed"))?;
    session.call(method, params, Some(page)).await
}

/// Send a command to every tab this session is attached to. Best effort: a tab
/// may close half way through.
pub async fn every_tab_call(profile_id: &str, method: &str, params: Value) {
    let Some(session) = get(profile_id) else {
        return;
    };
    let ids: Vec<String> = session
        .tab_sessions
        .lock()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    for id in ids {
        let _ = session.call(method, params.clone(), Some(id)).await;
    }
}

/// Every tab of the profile's browser.
pub async fn tabs(profile_id: &str) -> Result<Vec<Tab>> {
    get(profile_id)
        .context(crate::errcode::code("cdp.profileNotAttached"))?
        .tabs()
        .await
}

/// The tab page commands go to; `None` once it has closed.
pub fn current_tab(profile_id: &str) -> Option<String> {
    let session = get(profile_id)?;
    let page = session.page()?;
    let map = session.tab_sessions.lock().ok()?;
    map.iter()
        .find(|(_, id)| **id == page)
        .map(|(tab, _)| tab.clone())
}

/// Send page commands to this tab from now on. A background tab draws nothing
/// and tells its page it is hidden, so it is told to act as the one on screen.
/// Not `Target.activateTarget`: that raises the window over the operator's work.
pub async fn use_tab(profile_id: &str, tab_id: &str) -> Result<()> {
    let session = get(profile_id).context(crate::errcode::code("cdp.profileNotAttached"))?;
    session.use_tab(tab_id).await?;
    page_call(
        profile_id,
        "Emulation.setFocusEmulationEnabled",
        json!({ "enabled": true }),
    )
    .await?;
    Ok(())
}

/// Send a browser-level command (no page session).
pub async fn browser_call(profile_id: &str, method: &str, params: Value) -> Result<Value> {
    let session = get(profile_id).context(crate::errcode::code("cdp.profileNotAttached"))?;
    session.call(method, params, None).await
}

/// A subscription to the event stream, taken BEFORE the command that should
/// produce the event. Taking it afterwards is a race the run loses roughly
/// whenever the machine is busy.
pub struct EventWait {
    rx: broadcast::Receiver<CdpEvent>,
    /// The tab in use when the wait began: another tab finishing its load must
    /// not end a wait for this one.
    page: Option<String>,
}

/// Subscribe to every event on a profile's session.
///
/// Callers that want one named event should use `watch`; this is for the ones
/// that record a stream of them and cannot know the names in advance.
pub fn subscribe(profile_id: &str) -> Option<broadcast::Receiver<CdpEvent>> {
    Some(get(profile_id)?.events.subscribe())
}

pub fn watch(profile_id: &str) -> Option<EventWait> {
    let session = get(profile_id)?;
    Some(EventWait {
        rx: session.events.subscribe(),
        page: session.page(),
    })
}

impl EventWait {
    /// Wait for one named event. False on timeout, or if the connection closed
    /// first — either way the caller should treat the step as failed rather
    /// than assume the page is ready.
    pub async fn until(mut self, method: &str, timeout: std::time::Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            match tokio::time::timeout(left, self.rx.recv()).await {
                Ok(Ok(seen)) if seen.method == method && seen.session == self.page => return true,
                Ok(Ok(_)) => continue,
                // Lagged: events were dropped while we were not reading. The
                // one we want may have been among them, so keep waiting
                // rather than report a failure we cannot prove.
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(broadcast::error::RecvError::Closed)) => return false,
                Err(_) => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_that_was_never_attached_is_not_attached() {
        assert!(!is_attached("no-such-profile"));
    }

    #[tokio::test]
    async fn a_call_against_an_unattached_profile_fails_rather_than_hangs() {
        // The runner turns this into a failed step. If it hung instead, a run
        // against a profile that died would never finish or report.
        let err = page_call("no-such-profile", "Page.reload", json!({}))
            .await
            .expect_err("a call with no session must fail");
        let english = crate::errcode::resolve_to_english(&err.to_string());
        assert!(
            english.contains("not attached"),
            "the error should say why: {english}"
        );
    }

    #[test]
    fn detaching_something_never_attached_is_harmless() {
        detach("no-such-profile");
        assert!(!is_attached("no-such-profile"));
    }

    #[test]
    fn there_is_no_event_stream_for_an_unattached_profile() {
        assert!(watch("no-such-profile").is_none());
    }
}
