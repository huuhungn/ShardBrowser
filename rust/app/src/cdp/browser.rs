//! A profile's browser over CDP: the pages in attach order, their frames, lifecycle events and
//! isolated worlds, kept from CDP events the way patchright's CRBrowser/CRPage/FrameManager do
//! (Playwright and patchright are Apache-2.0; see vendor/playwright/NOTICE). Unlike patchright
//! this never sends `Log.enable`, and `Fetch.enable` or `Browser.setDownloadBehavior` only while
//! a route is set or a download awaited (owner decision QO2); like it, it never sends
//! `Runtime.enable`, `Console.enable` or `Runtime.addBinding`.

use super::conn::{CLOSED, Conn};
use super::net::{Download, Net};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone)]
pub struct World {
    pub context: i64,
    pub utility: String,
    pub injected: Option<String>,
}

pub struct Frame {
    pub id: String,
    pub parent: Option<String>,
    /// The session that owns the frame: the page's, or an out-of-process iframe's.
    pub session: String,
    pub name: String,
    pub url: String,
    pub loader: String,
    /// Bumped on every committed new document.
    pub doc_seq: u64,
    /// Bumped on every navigation, same-document ones included.
    pub nav_seq: u64,
    pub fired: Vec<&'static str>,
    pub world: Option<World>,
    /// The main resource's response headers of a document: (loaderId, headers).
    pub response: Option<(String, Value)>,
    /// Bumped on every `Page.frameStoppedLoading`.
    pub stopped: u64,
}

pub struct Page {
    pub target_id: String,
    pub session: String,
    pub closed: bool,
    pub ready: bool,
    /// Attach order; the main frame has no parent.
    pub frames: Vec<Frame>,
    /// The page's keyboard, mouse and drag state (Playwright's `Keyboard`, `Mouse`, `DragManager`).
    pub input: super::input::State,
    /// Bumped on every navigation the main frame's document asks for (`frameRequestedNavigation`).
    pub requested: u64,
    /// The data of the last `Input.dragIntercepted`.
    pub drag_intercepted: Option<Value>,
    pub net: Net,
    /// `page.setViewportSize`: the emulated viewport.
    pub viewport: Option<(Value, Value)>,
    /// The page that opened this one (`targetInfo.openerId`), when attached.
    pub opener: Option<String>,
}

#[derive(Default)]
pub struct State {
    pub pages: Vec<Page>,
    /// sessionId → page target id, for the page's own session and its iframes'.
    sessions: HashMap<String, String>,
    pub active: Option<String>,
    /// Downloads seen while `browser_wait_for_download` waited, in order.
    pub downloads: Vec<Download>,
    /// `browser_wait_for_download` calls in progress.
    pub download_waits: usize,
    pub artifacts: Option<PathBuf>,
    /// The params of every `Page.fileChooserOpened`, sent only while `browser_set_files`
    /// intercepts the picker.
    pub file_choosers: Vec<Value>,
}

impl State {
    /// `_onDownloadWillBegin`: the page of the frame, or its opener while that page is not
    /// initialized (a new tab is not until its first navigation commits, which a download's
    /// never does).
    pub fn download_owner(&self, frame: &str) -> Option<String> {
        let initialized = |p: &Page| p.ready && p.url() != ":";
        let owner = self.pages.iter().find(|p| p.owns_frame(frame))?;
        if initialized(owner) {
            return Some(owner.target_id.clone());
        }
        let opener = owner.opener.as_deref()?;
        let opener = self.pages.iter().find(|p| p.target_id == opener)?;
        initialized(opener).then(|| opener.target_id.clone())
    }

    /// A `browser_wait_for_download` call ended. The last one drops what the waits saw and
    /// returns true.
    pub fn download_wait_ended(&mut self) -> bool {
        self.download_waits -= 1;
        if self.download_waits == 0 {
            self.downloads.clear();
        }
        self.download_waits == 0
    }

    /// Every session of the page: its own first, then its out-of-process iframes'.
    pub fn sessions_of(&self, page: &str) -> Vec<String> {
        let Some(p) = self.pages.iter().find(|p| p.target_id == page && !p.closed) else {
            return Vec::new();
        };
        let iframes = self
            .sessions
            .iter()
            .filter(|(session, target)| *target == page && **session != p.session)
            .map(|(session, _)| session.clone());
        std::iter::once(p.session.clone()).chain(iframes).collect()
    }
}

struct Shared {
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    conn: OnceLock<Weak<Conn>>,
    world_name: String,
    /// `/json/version`'s user agent, which patchright's `_platform()` reads.
    user_agent: String,
}

pub struct Browser {
    pub conn: Arc<Conn>,
    shared: Arc<Shared>,
    /// The browser target session `human_*` attach their page sessions from (motion.rs),
    /// made once per connection as patchright's `_clientRootSession`.
    pub motion_root: tokio::sync::OnceCell<String>,
    /// Held by the `browser_set_files` call that has the file picker intercepted.
    pub choosing: Arc<tokio::sync::Mutex<()>>,
    /// Held by the `browser_wait_for_download` call that clicked, until its download starts.
    pub downloading: tokio::sync::Mutex<()>,
}

/// The `load`/`domcontentloaded` events a frame and all of its descendants fired
/// (Playwright's `_subtreeLifecycleEvents`).
pub fn subtree_fired(page: &Page, frame_id: &str, event: &str) -> bool {
    let Some(frame) = page.frames.iter().find(|f| f.id == frame_id) else {
        return false;
    };
    frame.fired.contains(&event)
        && page
            .frames
            .iter()
            .filter(|f| f.parent.as_deref() == Some(frame_id))
            .all(|child| subtree_fired(page, &child.id, event))
}

impl Page {
    pub fn main(&self) -> Option<&Frame> {
        self.frames.iter().find(|f| f.parent.is_none())
    }

    pub fn frame(&self, id: &str) -> Option<&Frame> {
        self.frames.iter().find(|f| f.id == id)
    }

    /// Whether a click in the frame `from` can make the frame `to` open a file picker. Chromium
    /// lets the clicked frame, its ancestors and frames of its origin; a picker of any other
    /// frame (an ad) comes from something else.
    pub fn click_reaches(&self, from: &str, to: &str) -> bool {
        let mut up = self.frame(from);
        while let Some(f) = up {
            if f.id == to {
                return true;
            }
            up = f.parent.as_deref().and_then(|id| self.frame(id));
        }
        let origin = |id| {
            let url = reqwest::Url::parse(&self.frame(id)?.url).ok()?;
            Some(url.origin()).filter(|o| o.is_tuple())
        };
        origin(from).is_some_and(|o| origin(to) == Some(o))
    }

    fn frame_mut(&mut self, id: &str) -> Option<&mut Frame> {
        self.frames.iter_mut().find(|f| f.id == id)
    }

    /// A request's `frameId` names one of the page's frames (or the page's own target).
    pub fn owns_frame(&self, id: &str) -> bool {
        !id.is_empty() && (id == self.target_id || self.frame(id).is_some())
    }

    pub fn url(&self) -> String {
        self.main().map(|f| f.url.clone()).unwrap_or_default()
    }

    /// `page.frames()`: the main frame, then every child depth first in attach order.
    pub fn frame_order(&self) -> Vec<&Frame> {
        fn walk<'a>(page: &'a Page, frame: &'a Frame, out: &mut Vec<&'a Frame>) {
            out.push(frame);
            for child in page
                .frames
                .iter()
                .filter(|f| f.parent.as_deref() == Some(frame.id.as_str()))
            {
                walk(page, child, out);
            }
        }
        let mut out = Vec::new();
        if let Some(main) = self.main() {
            walk(self, main, &mut out);
        }
        out
    }

    fn remove_children(&mut self, id: &str) {
        let children: Vec<String> = self
            .frames
            .iter()
            .filter(|f| f.parent.as_deref() == Some(id))
            .map(|f| f.id.clone())
            .collect();
        for child in children {
            self.remove_children(&child);
            self.frames.retain(|f| f.id != child);
        }
    }

    fn add_frame(&mut self, id: &str, parent: Option<&str>, session: &str) {
        if self.frame(id).is_none() {
            self.frames.push(Frame {
                id: id.to_owned(),
                parent: parent.map(str::to_owned),
                session: session.to_owned(),
                name: String::new(),
                url: String::new(),
                loader: String::new(),
                doc_seq: 0,
                nav_seq: 0,
                fired: Vec::new(),
                world: None,
                response: None,
                stopped: 0,
            });
        }
    }

    fn navigated(&mut self, frame: &Value, session: &str) {
        let s = |k: &str| frame.get(k).and_then(Value::as_str).unwrap_or("");
        let id = s("id").to_owned();
        let parent = frame.get("parentId").and_then(Value::as_str);
        self.add_frame(&id, parent, session);
        self.remove_children(&id);
        if let Some(f) = self.frame_mut(&id) {
            f.session = session.to_owned();
            f.url = format!("{}{}", s("url"), s("urlFragment"));
            f.name = s("name").to_owned();
            if f.loader != s("loaderId") {
                f.response = f.response.take().filter(|(l, _)| l == s("loaderId"));
            }
            f.loader = s("loaderId").to_owned();
            f.doc_seq += 1;
            f.nav_seq += 1;
            f.fired.clear();
            f.world = None;
        }
    }

    /// `Page.getFrameTree` of a new session, unless the page moved on before the reply was read.
    fn first_frame_tree(&mut self, tree: &Value, session: &str) {
        let id = tree["frame"]["id"].as_str().unwrap_or_default();
        let moved_on = |f: &Frame| f.session == session && !f.loader.is_empty();
        if !self.frame(id).is_some_and(moved_on) {
            self.frame_tree(tree, session);
        }
    }

    fn frame_tree(&mut self, tree: &Value, session: &str) {
        self.navigated(&tree["frame"], session);
        for child in tree["childFrames"].as_array().into_iter().flatten() {
            self.frame_tree(child, session);
        }
    }
}

impl Browser {
    /// `chromium.connectOverCDP(http_url)`: `/json/version`, the browser WebSocket, auto-attach,
    /// and every existing page initialized.
    pub async fn connect(http_url: &str) -> Result<Arc<Browser>, String> {
        let version = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?
            .get(format!("{}/json/version/", http_url.trim_end_matches('/')))
            .send()
            .await
            .map_err(|e| format!("browserType.connectOverCDP: {e}"))?
            .bytes()
            .await
            .map_err(|e| format!("browserType.connectOverCDP: {e}"))?;
        let version: Value = serde_json::from_slice(&version)
            .map_err(|e| format!("browserType.connectOverCDP: {e}"))?;
        let ws = version["webSocketDebuggerUrl"].as_str().ok_or(
            "browserType.connectOverCDP: no webSocketDebuggerUrl in /json/version".to_owned(),
        )?;
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            changed: watch::channel(0).0,
            conn: OnceLock::new(),
            world_name: format!("__shardx_{}", uuid::Uuid::new_v4().simple()),
            user_agent: version["User-Agent"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        });
        let events = shared.clone();
        let conn = Conn::connect(
            ws,
            Box::new(move |session, method, params| events.event(session, method, params)),
        )
        .await
        .map_err(|e| format!("browserType.connectOverCDP: {e}"))?;
        let _ = shared.conn.set(Arc::downgrade(&conn));
        eprintln!("[shardx-mcp] CDP connected");
        // patchright removes its artifacts directory when the browser disconnects.
        let (closed, state) = (conn.clone(), shared.clone());
        tokio::spawn(async move {
            closed.wait_closed().await;
            let dir = state.state.lock().unwrap().artifacts.take();
            if let Some(dir) = dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        });
        let browser = Arc::new(Browser {
            conn,
            shared,
            motion_root: Default::default(),
            choosing: Arc::default(),
            downloading: Default::default(),
        });
        // Existing targets attach before this returns.
        browser
            .conn
            .send(
                None,
                "Target.setAutoAttach",
                json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
            )
            .await
            .map_err(|e| format!("browserType.connectOverCDP: {e}"))?;
        browser
            .wait(Duration::from_secs(30), |s| {
                s.pages.iter().all(|p| p.ready || p.closed).then_some(())
            })
            .await;
        Ok(browser)
    }

    pub fn connected(&self) -> bool {
        !self.conn.is_closed()
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.shared.state.lock().unwrap())
    }

    pub fn world_name(&self) -> &str {
        &self.shared.world_name
    }

    /// CRBrowser `_platform() === "mac"`: the keyboard then sends macOS editing commands.
    pub fn is_mac(&self) -> bool {
        let ua = &self.shared.user_agent;
        !ua.contains("Windows") && ua.contains("Macintosh")
    }

    /// Waits until `cond` holds (checked on every state change), up to `timeout`.
    pub async fn wait<T>(
        &self,
        timeout: Duration,
        cond: impl Fn(&State) -> Option<T>,
    ) -> Option<T> {
        let deadline = Instant::now() + timeout;
        let mut rx = self.shared.changed.subscribe();
        loop {
            if let Some(v) = cond(&self.shared.state.lock().unwrap()) {
                return Some(v);
            }
            if self.conn.is_closed() {
                return None;
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                _ => return cond(&self.shared.state.lock().unwrap()),
            }
        }
    }

    /// `existingPageFor` in index.js: the last page used while it is open, else the first page
    /// that is not DevTools; `None` when there is none.
    pub fn existing_page(&self) -> Option<String> {
        self.with(|s| {
            if let Some(active) = &s.active
                && s.pages
                    .iter()
                    .any(|p| &p.target_id == active && !p.closed && p.ready)
            {
                return Some(active.clone());
            }
            let first = s
                .pages
                .iter()
                .find(|p| p.ready && !p.closed && !p.url().starts_with("devtools://"))
                .map(|p| p.target_id.clone());
            s.active = first.clone();
            first
        })
    }

    /// The active page (`pageFor` in index.js): `existing_page`, else a new one.
    pub async fn page(&self) -> Result<String, String> {
        if let Some(page) = self.existing_page() {
            return Ok(page);
        }
        let id = self.new_page().await?;
        self.with(|s| s.active = Some(id.clone()));
        Ok(id)
    }

    /// `context.newPage()`: a new about:blank tab, once initialized.
    pub async fn new_page(&self) -> Result<String, String> {
        let created = self
            .conn
            .send(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        let id = created["targetId"].as_str().unwrap_or_default().to_owned();
        let found = self
            .wait(Duration::from_secs(30), |s| {
                s.pages
                    .iter()
                    .any(|p| p.target_id == id && p.ready)
                    .then_some(())
            })
            .await;
        found.ok_or_else(|| CLOSED.to_owned())?;
        Ok(id)
    }

    /// The page's main frame: (frame id, owning session).
    pub fn main_frame(&self, page: &str) -> Result<(String, String), String> {
        self.with(|s| {
            let p = s.pages.iter().find(|p| p.target_id == page && !p.closed);
            p.and_then(Page::main)
                .map(|f| (f.id.clone(), f.session.clone()))
                .ok_or_else(|| CLOSED.to_owned())
        })
    }

    /// Names the main frame's current document: it changes with every new document (not with a
    /// same-document navigation), also when the frame is swapped to another process.
    pub fn doc_key(&self, page: &str) -> String {
        self.with(|s| {
            let main = s
                .pages
                .iter()
                .find(|p| p.target_id == page)
                .and_then(Page::main);
            main.map(|f| format!("{}/{}/{}", f.id, f.loader, f.doc_seq))
                .unwrap_or_default()
        })
    }

    pub fn page_url(&self, page: &str) -> String {
        self.with(|s| {
            s.pages
                .iter()
                .find(|p| p.target_id == page)
                .map(Page::url)
                .unwrap_or_default()
        })
    }

    pub fn is_closed(&self, page: &str) -> bool {
        self.with(|s| !s.pages.iter().any(|p| p.target_id == page && !p.closed))
    }

    // ---------- events ----------
}

impl Shared {
    fn conn(&self) -> Option<Arc<Conn>> {
        self.conn.get().and_then(Weak::upgrade)
    }

    fn event(self: &Arc<Self>, session: Option<&str>, method: &str, p: &Value) {
        let s = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or("");
        let mut state = self.state.lock().unwrap();
        let page_of = |state: &mut State, session: Option<&str>| -> Option<usize> {
            let target = state.sessions.get(session?)?.clone();
            state.pages.iter().position(|p| p.target_id == target)
        };
        match method {
            "Target.attachedToTarget" => {
                let info = &p["targetInfo"];
                let kind = info["type"].as_str().unwrap_or("");
                let child = s("sessionId").to_owned();
                let waiting = p["waitingForDebugger"].as_bool().unwrap_or(false);
                let target = info["targetId"].as_str().unwrap_or("").to_owned();
                match (session, kind) {
                    (None, "page") => {
                        state.sessions.insert(child.clone(), target.clone());
                        state.pages.push(Page {
                            target_id: target,
                            session: child.clone(),
                            closed: false,
                            ready: false,
                            frames: Vec::new(),
                            input: Default::default(),
                            requested: 0,
                            drag_intercepted: None,
                            net: Net::default(),
                            viewport: None,
                            opener: info["openerId"].as_str().map(str::to_owned),
                        });
                        self.spawn_init(child, None, waiting);
                    }
                    (Some(parent), "iframe") => {
                        if let Some(page) = state.sessions.get(parent).cloned() {
                            state.sessions.insert(child.clone(), page);
                            self.spawn_init(child, Some(target), waiting);
                        }
                    }
                    // A browser target session of our own (motion.rs), as CRBrowser skips it.
                    (None, "browser") => {}
                    (None, _) => {
                        // Not a page: let it run, and drop it as patchright does.
                        if let Some(conn) = self.conn() {
                            let child2 = child.clone();
                            tokio::spawn(async move {
                                if waiting {
                                    let _ = conn
                                        .send(
                                            Some(&child2),
                                            "Runtime.runIfWaitingForDebugger",
                                            json!({}),
                                        )
                                        .await;
                                }
                                let _ = conn
                                    .send(
                                        None,
                                        "Target.detachFromTarget",
                                        json!({ "sessionId": child2 }),
                                    )
                                    .await;
                            });
                        }
                    }
                    (Some(_), _) => {
                        // A worker of a page: only let it run.
                        if waiting && let Some(conn) = self.conn() {
                            conn.spawn_send(
                                Some(&child),
                                "Runtime.runIfWaitingForDebugger",
                                json!({}),
                            );
                        }
                    }
                }
            }
            "Target.detachedFromTarget" => {
                let gone = s("sessionId");
                if let Some(i) = page_of(&mut state, Some(gone))
                    && state.pages[i].session == gone
                {
                    let page = state.pages.remove(i);
                    state.sessions.retain(|_, target| *target != page.target_id);
                }
                state.sessions.remove(gone);
            }
            "Inspector.targetCrashed" => {
                if let Some(i) = page_of(&mut state, session) {
                    state.pages[i].closed = true;
                }
            }
            "Page.frameAttached" => {
                if let (Some(i), Some(session)) = (page_of(&mut state, session), session) {
                    let parent = p.get("parentFrameId").and_then(Value::as_str);
                    state.pages[i].add_frame(s("frameId"), parent, session);
                }
            }
            "Page.frameNavigated" => {
                if let (Some(i), Some(session)) = (page_of(&mut state, session), session) {
                    let page = &mut state.pages[i];
                    let frame = &p["frame"];
                    if frame.get("parentId").is_none() && page.session == session {
                        page.net
                            .new_document(frame["loaderId"].as_str().unwrap_or(""));
                    }
                    page.navigated(frame, session);
                }
            }
            "Page.navigatedWithinDocument" => {
                if let Some(i) = page_of(&mut state, session)
                    && let Some(f) = state.pages[i].frame_mut(s("frameId"))
                {
                    f.url = s("url").to_owned();
                    f.nav_seq += 1;
                }
            }
            "Page.frameDetached" => {
                // A frame swapped to another process stays; its new session takes it over.
                if s("reason") != "swap"
                    && let Some(i) = page_of(&mut state, session)
                {
                    let id = s("frameId").to_owned();
                    let page = &mut state.pages[i];
                    page.remove_children(&id);
                    page.frames.retain(|f| f.id != id);
                }
            }
            "Page.frameRequestedNavigation" => {
                if s("disposition") == "currentTab"
                    && let Some(i) = page_of(&mut state, session)
                    && state.pages[i].main().is_some_and(|f| f.id == s("frameId"))
                {
                    state.pages[i].requested += 1;
                }
            }
            "Page.frameStoppedLoading" => {
                if let Some(i) = page_of(&mut state, session)
                    && let Some(f) = state.pages[i].frame_mut(s("frameId"))
                {
                    f.stopped += 1;
                }
            }
            "Input.dragIntercepted" => {
                if let Some(i) = page_of(&mut state, session) {
                    state.pages[i].drag_intercepted = Some(p["data"].clone());
                }
            }
            "Page.lifecycleEvent" => {
                let event = match s("name") {
                    "load" => Some("load"),
                    "DOMContentLoaded" => Some("domcontentloaded"),
                    // Chrome's own idle signal stands in for Playwright's request count (plan 7).
                    "networkIdle" => Some("networkidle"),
                    _ => None,
                };
                if let (Some(event), Some(i)) = (event, page_of(&mut state, session))
                    && let Some(f) = state.pages[i].frame_mut(s("frameId"))
                    && !f.fired.contains(&event)
                {
                    f.fired.push(event);
                }
            }
            "Network.responseReceived" => {
                if let Some(i) = page_of(&mut state, session) {
                    let page = &mut state.pages[i];
                    page.net.response_received(p);
                    if s("type") == "Document"
                        && s("requestId") == s("loaderId")
                        && let Some(f) = page.frame_mut(s("frameId"))
                    {
                        f.response =
                            Some((s("loaderId").to_owned(), p["response"]["headers"].clone()));
                    }
                }
            }
            "Network.requestWillBeSent" => {
                // Requests of no frame of the page (the favicon) are not the page's.
                if let Some(i) = page_of(&mut state, session)
                    && state.pages[i].owns_frame(s("frameId"))
                {
                    state.pages[i].net.request_will_be_sent(p);
                }
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                if let Some(i) = page_of(&mut state, session) {
                    state.pages[i]
                        .net
                        .loading_done(p, method == "Network.loadingFinished");
                }
            }
            "Fetch.requestPaused" => {
                if let Some(conn) = self.conn() {
                    match page_of(&mut state, session) {
                        Some(i) if state.pages[i].owns_frame(s("frameId")) => {
                            state.pages[i].net.request_paused(&conn, session, p)
                        }
                        _ => conn.spawn_send(
                            session,
                            "Fetch.continueRequest",
                            json!({ "requestId": p["requestId"] }),
                        ),
                    }
                }
                return;
            }
            "Fetch.authRequired" => {
                if let Some(conn) = self.conn() {
                    conn.spawn_send(
                        session,
                        "Fetch.continueWithAuth",
                        json!({ "requestId": p["requestId"], "authChallengeResponse": { "response": "Default" } }),
                    );
                }
                return;
            }
            "Browser.downloadWillBegin" => {
                if let Some(page) = state.download_owner(s("frameId")) {
                    state.downloads.push(Download {
                        guid: s("guid").to_owned(),
                        page,
                        url: s("url").to_owned(),
                        name: s("suggestedFilename").to_owned(),
                        state: None,
                    });
                }
            }
            "Browser.downloadProgress" => {
                if matches!(s("state"), "completed" | "canceled")
                    && let Some(d) = state.downloads.iter_mut().find(|d| d.guid == s("guid"))
                {
                    d.state = Some(s("state").to_owned());
                }
            }
            "Page.fileChooserOpened" => {
                state.file_choosers.push(p.clone());
            }
            "Page.javascriptDialogOpening" => {
                // The first `dialog` listener decides; with none Playwright accepts
                // `beforeunload` and dismisses the others.
                let listener = page_of(&mut state, session)
                    .and_then(|i| state.pages[i].net.dialogs.first().cloned());
                let params = match listener {
                    Some((_, true, Some(text))) => json!({ "accept": true, "promptText": text }),
                    Some((_, accept, _)) => json!({ "accept": accept }),
                    None => json!({ "accept": s("type") == "beforeunload" }),
                };
                if let Some(conn) = self.conn() {
                    conn.spawn_send(session, "Page.handleJavaScriptDialog", params);
                }
            }
            _ => return,
        }
        drop(state);
        self.changed.send_modify(|n| *n += 1);
    }

    /// CRPage/FrameSession `_initialize`, minus `Log.enable`, `Fetch.enable` and the init-script
    /// machinery patchright needs for its own bindings.
    fn spawn_init(self: &Arc<Self>, session: String, oopif: Option<String>, waiting: bool) {
        let Some(conn) = self.conn() else { return };
        let shared = self.clone();
        tokio::spawn(async move {
            let s = Some(session.as_str());
            let tree = async {
                let (_, tree) = tokio::join!(
                    conn.send(s, "Page.enable", json!({})),
                    conn.send(s, "Page.getFrameTree", json!({}))
                );
                let Ok(tree) = tree else { return };
                {
                    let mut state = shared.state.lock().unwrap();
                    let target = state.sessions.get(&session).cloned();
                    if let Some(page) = state
                        .pages
                        .iter_mut()
                        .find(|p| Some(&p.target_id) == target.as_ref())
                    {
                        page.first_frame_tree(&tree["frameTree"], &session);
                    }
                }
                shared.changed.send_modify(|n| *n += 1);
                // Chromium answers with the events its frames already fired: only now are the
                // frames there to take them.
                let _ = conn
                    .send(
                        s,
                        "Page.setLifecycleEventsEnabled",
                        json!({ "enabled": true }),
                    )
                    .await;
            };
            let world = shared.world_name.clone();
            let mut sends = vec![
                conn.send(
                    s,
                    "Target.setAutoAttach",
                    json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
                ),
                conn.send(
                    s,
                    "Page.addScriptToEvaluateOnNewDocument",
                    json!({ "source": "", "worldName": world }),
                ),
                conn.send(s, "Network.enable", json!({})),
            ];
            if oopif.is_none() {
                sends.push(conn.send(
                    s,
                    "Emulation.setFocusEmulationEnabled",
                    json!({ "enabled": true }),
                ));
            } else {
                // NetworkManager.addSession: the page's routes and extra headers reach the
                // iframe before it runs.
                let (intercepting, headers) = {
                    let state = shared.state.lock().unwrap();
                    let target = state.sessions.get(&session);
                    let net = state
                        .pages
                        .iter()
                        .find(|p| Some(&p.target_id) == target)
                        .map(|p| &p.net);
                    (
                        net.is_some_and(|n| n.intercepting),
                        net.map(|n| n.extra_headers.clone()).unwrap_or_default(),
                    )
                };
                if intercepting {
                    sends.push(conn.send(
                        s,
                        "Network.setCacheDisabled",
                        json!({ "cacheDisabled": true }),
                    ));
                    sends.push(conn.send(s, "Fetch.enable", super::net::fetch_patterns()));
                }
                if !headers.is_empty() {
                    sends.push(conn.send(
                        s,
                        "Network.setExtraHTTPHeaders",
                        json!({ "headers": headers }),
                    ));
                }
            }
            if waiting {
                sends.push(conn.send(s, "Runtime.runIfWaitingForDebugger", json!({})));
            }
            // All go out in this order before any reply is awaited: a tab a link opened answers
            // `Page` commands only once it runs, so waiting for them first would hang it for good.
            tokio::join!(biased; tree, futures_util::future::join_all(sends));
            if oopif.is_none() {
                let mut state = shared.state.lock().unwrap();
                if let Some(page) = state.pages.iter_mut().find(|p| p.session == session) {
                    page.ready = true;
                }
            }
            shared.changed.send_modify(|n| *n += 1);
        });
    }
}

/// Forget the worlds of a frame whose context went away (navigation, crash).
pub fn drop_world(state: &mut State, page: &str, frame: &str, context: i64) {
    if let Some(f) = state
        .pages
        .iter_mut()
        .find(|p| p.target_id == page)
        .and_then(|p| p.frame_mut(frame))
        && f.world.as_ref().is_some_and(|w| w.context == context)
    {
        f.world = None;
    }
}

pub fn forget_world(state: &mut State, page: &str, frame: &str) {
    if let Some(f) = state
        .pages
        .iter_mut()
        .find(|p| p.target_id == page)
        .and_then(|p| p.frame_mut(frame))
    {
        f.world = None;
    }
}

pub fn set_world(state: &mut State, page: &str, frame: &str, doc_seq: u64, world: World) {
    if let Some(f) = state
        .pages
        .iter_mut()
        .find(|p| p.target_id == page)
        .and_then(|p| p.frame_mut(frame))
        && f.doc_seq == doc_seq
    {
        f.world = Some(world);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(id: &str, url: &str, opener: Option<&str>) -> Page {
        let mut p = Page {
            target_id: id.into(),
            session: format!("s-{id}"),
            closed: false,
            ready: true,
            frames: Vec::new(),
            input: Default::default(),
            requested: 0,
            drag_intercepted: None,
            net: Net::default(),
            viewport: None,
            opener: opener.map(str::to_owned),
        };
        p.add_frame(id, None, &format!("s-{id}"));
        p.frame_mut(id).unwrap().url = url.into();
        p
    }

    /// A browser with one tab, to connect to. A `waiting` tab is a new one as ShardX (Chromium
    /// 159) has it: silent while it waits for the debugger, and already navigating when it
    /// answers. Any other has loaded, and its frame tree comes late.
    async fn stand_in(waiting: bool) -> String {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::Message;
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", http.local_addr().unwrap());
        let ws = format!("ws://{}/devtools/browser/x", cdp.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut tcp, _) = http.accept().await.unwrap();
            let _ = tcp.read(&mut [0; 4096]).await;
            let body = json!({ "webSocketDebuggerUrl": ws }).to_string();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tcp.write_all((head + &body).as_bytes()).await.unwrap();
        });
        tokio::spawn(async move {
            let (tcp, _) = cdp.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut held: Vec<Value> = Vec::new();
            let mut running = false;
            loop {
                let quiet = Duration::from_millis(if waiting { 60_000 } else { 100 });
                let Ok(next) = tokio::time::timeout(quiet, ws.next()).await else {
                    for m in held.drain(..) {
                        ws.send(Message::text(m.to_string())).await.unwrap();
                    }
                    continue;
                };
                let Some(Ok(Message::Text(text))) = next else {
                    return;
                };
                let msg: Value = serde_json::from_str(&text).unwrap();
                let frame = |url: &str, loader: &str| json!({ "id": "tab", "url": url, "loaderId": loader });
                let method = msg["method"].as_str().unwrap();
                let on_tab = msg["sessionId"] == "s";
                let result = match method {
                    "Page.getFrameTree" if waiting => {
                        json!({ "frameTree": { "frame": frame("", "") } })
                    }
                    "Page.getFrameTree" => {
                        json!({ "frameTree": { "frame": frame("http://a.test/", "L1") } })
                    }
                    _ => json!({}),
                };
                let mut out = vec![
                    json!({ "id": msg["id"], "sessionId": msg["sessionId"], "result": result }),
                ];
                match method {
                    "Page.setLifecycleEventsEnabled" => out.push(json!({ "method": "Page.lifecycleEvent", "sessionId": "s", "params": { "frameId": "tab", "loaderId": "L1", "name": "load" } })),
                    "Runtime.runIfWaitingForDebugger" => out.push(json!({ "method": "Page.frameNavigated", "sessionId": "s", "params": { "frame": frame("http://a.test/", "L1") } })),
                    _ if !on_tab => out.push(json!({ "method": "Target.attachedToTarget", "params": { "sessionId": "s", "waitingForDebugger": waiting, "targetInfo": { "targetId": "tab", "type": "page" } } })),
                    _ => {}
                }
                running |= method == "Runtime.runIfWaitingForDebugger";
                let hold = if waiting {
                    on_tab && !running
                } else {
                    method == "Page.getFrameTree"
                };
                if hold {
                    held.append(&mut out);
                    continue;
                }
                let ready = if waiting {
                    std::mem::take(&mut held)
                } else {
                    Vec::new()
                };
                for m in ready.into_iter().chain(out) {
                    ws.send(Message::text(m.to_string())).await.unwrap();
                }
            }
        });
        url
    }

    #[tokio::test]
    async fn a_new_tab_that_answers_only_once_it_runs_gets_ready() {
        let browser = Browser::connect(&stand_in(true).await).await.unwrap();
        let ready = |s: &State| {
            let page = s.pages.first()?;
            (page.ready && page.url() == "http://a.test/").then_some(())
        };
        let ready = browser.wait(Duration::from_secs(5), ready).await;
        assert!(ready.is_some(), "the tab is stuck or shows its old address");
    }

    #[tokio::test]
    async fn a_tab_loaded_before_the_connection_counts_as_loaded() {
        let browser = Browser::connect(&stand_in(false).await).await.unwrap();
        let loaded = |s: &State| {
            let page = s.pages.first()?;
            (page.ready && subtree_fired(page, "tab", "load")).then_some(())
        };
        let loaded = browser.wait(Duration::from_secs(5), loaded).await;
        assert!(loaded.is_some(), "the load event came before the frame");
    }

    #[test]
    fn a_click_reaches_its_frame_the_ancestors_and_its_origin() {
        let mut p = page("top", "https://shop.test/", None);
        for (id, parent, url) in [
            ("widget", "top", "https://upload.test/w"),
            ("ad", "top", "https://ad.test/"),
            ("inner", "ad", "https://shop.test/in-ad"),
            ("blank", "top", "about:blank"),
            ("blank2", "ad", "about:blank"),
        ] {
            p.add_frame(id, Some(parent), "s");
            p.frame_mut(id).unwrap().url = url.into();
        }
        assert!(p.click_reaches("widget", "widget"));
        assert!(p.click_reaches("widget", "top"));
        assert!(p.click_reaches("top", "inner"));
        assert!(!p.click_reaches("top", "ad"));
        assert!(!p.click_reaches("widget", "ad"));
        assert!(!p.click_reaches("blank", "blank2"));
        assert!(!p.click_reaches("top", "gone"));
    }

    #[test]
    fn a_download_of_a_tab_that_never_committed_goes_to_its_opener() {
        let mut state = State {
            pages: vec![
                page("opener", "http://a.test/", None),
                page("popup", ":", Some("opener")),
                page("tab", "http://b.test/", Some("opener")),
            ],
            ..State::default()
        };
        assert_eq!(state.download_owner("popup").as_deref(), Some("opener"));
        assert_eq!(state.download_owner("tab").as_deref(), Some("tab"));
        assert_eq!(state.download_owner("nope"), None);
        // The download can come before the new tab has told its frames.
        state.pages[1].frames.clear();
        state.pages[1].ready = false;
        assert_eq!(state.download_owner("popup").as_deref(), Some("opener"));
        state.pages[0].ready = false;
        assert_eq!(state.download_owner("popup"), None);
    }

    #[test]
    fn only_the_last_of_two_download_waits_restores_the_behaviour() {
        let mut state = State {
            download_waits: 2,
            downloads: vec![Download {
                guid: "g1".into(),
                page: "p1".into(),
                url: "http://a.test/f".into(),
                name: "f".into(),
                state: None,
            }],
            ..State::default()
        };
        assert!(!state.download_wait_ended());
        assert_eq!(state.downloads.len(), 1, "the other wait still needs it");
        assert!(state.download_wait_ended());
        assert!(state.downloads.is_empty());
    }
}
