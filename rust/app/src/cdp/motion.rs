//! The session behind the `human_*` tools: `motionFor` and the pointer state of mcp/index.js
//! after PR-M. The engine answers `Motion` only on a page session (MOTION-MEASUREMENT.md), so a
//! profile keeps its own session on its active page, attached as patchright's
//! `context.newCDPSession(page)` does: `Target.attachToTarget` on a browser target session.

use super::browser::Browser;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

pub struct Motion {
    browser: Weak<Browser>,
    page: String,
    /// The browser target session the page session hangs off (patchright's `_clientRootSession`).
    root: String,
    session: String,
    pointer: AtomicBool,
}

/// profile id → its Motion session (`motion` in index.js).
static MOTION: LazyLock<Mutex<HashMap<String, Arc<Motion>>>> = LazyLock::new(Mutex::default);

impl Motion {
    /// `m.session.send(method, params)`, failing as patchright's client does.
    pub async fn send(&self, b: &Browser, method: &str, params: Value) -> Result<Value, String> {
        b.conn
            .send(Some(&self.session), method, params)
            .await
            .map_err(|e| format!("cdpSession.send: {e}"))
    }

    pub fn has_pointer(&self) -> bool {
        self.pointer.load(Ordering::SeqCst)
    }

    pub fn set_pointer(&self, on: bool) {
        self.pointer.store(on, Ordering::SeqCst);
    }
}

/// `motionFor(profileId, page)`: the profile's session while it belongs to this open page of
/// this connection; otherwise the old one is detached (errors ignored) and a new one attached,
/// without a pointer.
pub async fn motion_for(
    profile: &str,
    b: &Arc<Browser>,
    page: &str,
) -> Result<Arc<Motion>, String> {
    let cur = MOTION.lock().unwrap().get(profile).cloned();
    let ours = cur.filter(|m| std::ptr::eq(m.browser.as_ptr(), Arc::as_ptr(b)));
    let open = b.with(|s| s.pages.iter().any(|p| p.target_id == page && !p.closed));
    if let Some(m) = ours.as_ref().filter(|m| m.page == page && open) {
        return Ok(m.clone());
    }
    let root = match &ours {
        Some(m) => {
            let detach = json!({ "sessionId": m.session });
            let _ = b
                .conn
                .send(Some(&m.root), "Target.detachFromTarget", detach)
                .await;
            m.root.clone()
        }
        None => attach(b, None, "Target.attachToBrowserTarget", json!({})).await?,
    };
    let target = json!({ "targetId": page, "flatten": true });
    let session = attach(b, Some(&root), "Target.attachToTarget", target).await?;
    let m = Arc::new(Motion {
        browser: Arc::downgrade(b),
        page: page.to_owned(),
        root,
        session,
        pointer: AtomicBool::new(false),
    });
    MOTION.lock().unwrap().insert(profile.to_owned(), m.clone());
    Ok(m)
}

async fn attach(
    b: &Browser,
    session: Option<&str>,
    method: &str,
    params: Value,
) -> Result<String, String> {
    let r = b
        .conn
        .send(session, method, params)
        .await
        .map_err(|e| format!("browserContext.newCDPSession: {e}"))?;
    Ok(r["sessionId"].as_str().unwrap_or_default().to_owned())
}

/// `human_release_pointer`: destroys the profile's pointer if it has one; errors are ignored.
pub async fn release(profile: &str) {
    let Some(m) = MOTION.lock().unwrap().get(profile).cloned() else {
        return;
    };
    if m.has_pointer() {
        if let Some(b) = m.browser.upgrade() {
            let _ = m.send(&b, "Motion.destroyPointer", json!({})).await;
        }
        m.set_pointer(false);
    }
}

/// `motion.delete(id)` in `stop_profile`.
pub fn forget(profile: &str) {
    MOTION.lock().unwrap().remove(profile);
}
