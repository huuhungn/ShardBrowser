//! One browser-level CDP WebSocket with flattened sessions: requests carry an optional
//! `sessionId`, replies are matched by id and events go to one callback in arrival order.

use futures_util::{SinkExt, StreamExt};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;

type Reply = Result<Value, String>;
/// A request waiting for its reply: (method, session, waiter).
type Pending = (String, Option<String>, oneshot::Sender<Reply>);

/// Called for every event, on the reader task, before the next message is read.
pub type OnEvent = Box<dyn Fn(Option<&str>, &str, &Value) + Send + Sync>;

pub struct Conn {
    /// `None` closes the socket.
    out: mpsc::UnboundedSender<Option<String>>,
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
    closed: watch::Sender<bool>,
}

/// patchright's message once the connection is gone (`TargetClosedError`).
pub const CLOSED: &str = "Target page, context or browser has been closed";

impl Conn {
    /// Connects to `ws_url`; `on_event` sees events until the socket closes.
    pub async fn connect(ws_url: &str, on_event: OnEvent) -> Result<Arc<Conn>, String> {
        let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
            max_message_size: Some(512 << 20),
            max_frame_size: Some(512 << 20),
            ..Default::default()
        };
        let (socket, _) = tokio_tungstenite::connect_async_with_config(ws_url, Some(config), false)
            .await
            .map_err(|e| e.to_string())?;
        let (mut sink, mut stream) = socket.split();
        let (out, mut outbox) = mpsc::unbounded_channel::<Option<String>>();
        let conn = Arc::new(Conn {
            out,
            next_id: AtomicU64::new(1),
            pending: Mutex::default(),
            closed: watch::channel(false).0,
        });
        tokio::spawn(async move {
            while let Some(Some(text)) = outbox.recv().await {
                if sink.send(Message::text(text)).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });
        let reader = conn.clone();
        tokio::spawn(async move {
            while let Some(Ok(message)) = stream.next().await {
                let text = match message {
                    Message::Text(text) => text.to_string(),
                    Message::Binary(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                    Message::Close(_) => break,
                    _ => continue,
                };
                let Ok(msg) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                    let waiter = reader.pending.lock().unwrap().remove(&id);
                    if let Some((method, _, tx)) = waiter {
                        let reply = match msg.get("error") {
                            Some(e) => Err(protocol_error(&method, e)),
                            None => Ok(msg.get("result").cloned().unwrap_or(json!({}))),
                        };
                        let _ = tx.send(reply);
                    }
                } else if let Some(method) = msg.get("method").and_then(Value::as_str) {
                    if method == "Target.detachedFromTarget" {
                        reader.fail_session(msg["params"]["sessionId"].as_str());
                    }
                    let session = msg.get("sessionId").and_then(Value::as_str);
                    on_event(session, method, msg.get("params").unwrap_or(&Value::Null));
                }
            }
            reader.closed.send_replace(true);
            for (_, (_, _, tx)) in reader.pending.lock().unwrap().drain() {
                let _ = tx.send(Err(CLOSED.to_owned()));
            }
            eprintln!("[shardx-mcp] CDP connection closed");
        });
        Ok(conn)
    }

    /// A detached session answers nothing more: its requests fail as patchright's
    /// `CRSession.dispose()` rejects them.
    fn fail_session(&self, session: Option<&str>) {
        let Some(session) = session else { return };
        let mut pending = self.pending.lock().unwrap();
        let gone: Vec<u64> = pending
            .iter()
            .filter(|(_, (_, s, _))| s.as_deref() == Some(session))
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            if let Some((_, _, tx)) = pending.remove(&id) {
                let _ = tx.send(Err(CLOSED.to_owned()));
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Resolves once the socket closed.
    pub async fn wait_closed(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }

    /// Closes the socket, as patchright's `browser.close()` does for a CDP connection: the
    /// browser keeps running.
    pub fn close(&self) {
        self.closed.send_replace(true);
        let _ = self.out.send(None);
    }

    pub async fn send(&self, session: Option<&str>, method: &str, params: Value) -> Reply {
        if self.is_closed() {
            return Err(CLOSED.to_owned());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = Map::new();
        msg.insert("id".into(), json!(id));
        msg.insert("method".into(), json!(method));
        msg.insert("params".into(), params);
        if let Some(session) = session {
            msg.insert("sessionId".into(), json!(session));
        }
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap()
            .insert(id, (method.to_owned(), session.map(str::to_owned), tx));
        if self.out.send(Some(Value::Object(msg).to_string())).is_err() {
            self.pending.lock().unwrap().remove(&id);
            return Err(CLOSED.to_owned());
        }
        rx.await.unwrap_or_else(|_| Err(CLOSED.to_owned()))
    }

    /// Fire and forget, for replies nobody reads (`_sendMayFail` in patchright).
    pub fn spawn_send(
        self: &Arc<Self>,
        session: Option<&str>,
        method: &'static str,
        params: Value,
    ) {
        let (conn, session) = (self.clone(), session.map(str::to_owned));
        tokio::spawn(async move {
            let _ = conn.send(session.as_deref(), method, params).await;
        });
    }
}

/// Playwright's `ProtocolError` text: `Protocol error (<method>): <message>`.
fn protocol_error(method: &str, error: &Value) -> String {
    let message = error.get("message").and_then(Value::as_str).unwrap_or("");
    let data = error.get("data").and_then(Value::as_str);
    match data {
        Some(data) => format!("Protocol error ({method}): {message} {data}"),
        None => format!("Protocol error ({method}): {message}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_detached_session_fails_its_pending_requests() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/devtools/browser/x", listener.local_addr().unwrap());
        // Never answers; detaches session "s1" after the first request on it.
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(text))) = ws.next().await {
                let msg: Value = serde_json::from_str(&text).unwrap();
                if msg["sessionId"] == "s1" {
                    let event = json!({ "method": "Target.detachedFromTarget", "params": { "sessionId": "s1" } });
                    ws.send(Message::text(event.to_string())).await.unwrap();
                }
            }
        });
        let conn = Conn::connect(&url, Box::new(|_, _, _| {})).await.unwrap();
        let other = conn.clone();
        let survivor =
            tokio::spawn(
                async move { other.send(Some("s2"), "Runtime.evaluate", json!({})).await },
            );
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.send(Some("s1"), "Runtime.callFunctionOn", json!({})),
        )
        .await
        .expect("the detach ends the request");
        assert_eq!(r.unwrap_err(), CLOSED);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!survivor.is_finished());
        survivor.abort();
    }
}
