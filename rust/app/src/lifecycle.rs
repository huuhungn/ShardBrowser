//! The safe-open lifecycle of mcp/safe-open-lifecycle.js and `stopStartedProfile` from
//! mcp/index.js: start a profile only when it is not running, and stop only the launch
//! instance this call started.

use crate::js::{self, prop, strict_eq, truthy};
use serde_json::{Value, json};

const CAPABILITY: &str = "launch-instance-ownership-v1";

/// The launcher calls the lifecycle makes for one profile.
pub trait Launcher {
    async fn running(&self) -> Result<Value, String>;
    async fn health(&self) -> Result<Value, String>;
    async fn start(&self, headless: bool) -> Result<Value, String>;
    /// `POST /profiles/{id}/stop-if-launch-instance`; the error carries the HTTP status.
    async fn stop_if_launch_instance(&self, pid: f64, token: &str) -> Result<(), (u16, String)>;
    async fn pause(&self) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

pub struct Session {
    was_running: bool,
    started_by_helper: bool,
    owned_pid: Option<f64>,
    owned_token: Option<String>,
}

/// `<expr>.find((item) => item.profile_id === id)` with the TypeErrors JS throws.
pub(crate) fn find_running<'a>(
    running: &'a Value,
    id: Option<&Value>,
    expr: &str,
) -> Result<Option<&'a Value>, String> {
    let items = match running {
        Value::Array(items) => items,
        Value::Null => return Err("Cannot read properties of null (reading 'find')".to_owned()),
        _ => return Err(format!("{expr}.find is not a function")),
    };
    for item in items {
        if strict_eq(prop(item, "profile_id")?, id) {
            return Ok(Some(item));
        }
    }
    Ok(None)
}

/// `v?.key`: `undefined` on anything but an object.
pub fn opt<'a>(v: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    v.and_then(Value::as_object).and_then(|o| o.get(key))
}

pub async fn acquire(
    l: &impl Launcher,
    id: Option<&Value>,
    headless: bool,
) -> Result<Session, String> {
    let name = js::string(id);
    let running = l.running().await?;
    if let Some(entry) = find_running(&running, id, "running")? {
        if !truthy(opt(opt(Some(entry), "cdp"), "http_url")) {
            return Err(format!("profile {name} is running without CDP"));
        }
        return Ok(Session {
            was_running: true,
            started_by_helper: false,
            owned_pid: None,
            owned_token: None,
        });
    }

    let health = l.health().await?;
    let capable = opt(Some(&health), "capabilities")
        .and_then(Value::as_array)
        .is_some_and(|c| c.iter().any(|c| c.as_str() == Some(CAPABILITY)));
    if !capable {
        return Err(
            "ShardX Launcher does not support exact launch-instance ownership; update Launcher before starting a profile"
                .to_owned(),
        );
    }

    let started = l.start(headless).await?;
    let pid = opt(Some(&started), "pid")
        .and_then(Value::as_f64)
        .filter(|n| n.fract() == 0.0 && *n > 0.0);
    let token = opt(Some(&started), "launch_instance_token")
        .and_then(Value::as_str)
        .filter(|t| !js::trim(t).is_empty());
    let Some(pid) = pid else {
        return Err(format!("profile {name} did not start with a valid PID"));
    };
    let Some(token) = token else {
        return Err(format!(
            "profile {name} did not start with a launch-instance token"
        ));
    };
    if !truthy(opt(opt(Some(&started), "cdp"), "http_url")) {
        let start_error = format!("profile {name} did not start with CDP");
        return Err(match stop_started(l, id, pid, token).await {
            Ok(()) => start_error,
            Err(e) => format!("{start_error}; startup cleanup failed: {e}"),
        });
    }
    Ok(Session {
        was_running: false,
        started_by_helper: true,
        owned_pid: Some(pid),
        owned_token: Some(token.to_owned()),
    })
}

/// `stopStartedProfile`: a 409 (another launch instance) is thrown at once; any other stop
/// failure only shows if the process is still listed after 60 polls 250 ms apart.
pub async fn stop_started(
    l: &impl Launcher,
    id: Option<&Value>,
    pid: f64,
    token: &str,
) -> Result<(), String> {
    let pid_text = js::string(Some(&json!(pid)));
    let mut stop_error = None;
    match l.stop_if_launch_instance(pid, token).await {
        Ok(()) => {}
        Err((409, e)) => return Err(e),
        Err((_, e)) => stop_error = Some(e),
    }
    let mut read_error = None;
    for _ in 0..60 {
        let current = l
            .running()
            .await
            .and_then(|running| Ok(find_running(&running, id, "running")?.cloned()));
        match current {
            Ok(current) => {
                if !current.is_some_and(|c| strict_eq(opt(Some(&c), "pid"), Some(&json!(pid)))) {
                    return Ok(());
                }
                read_error = None;
            }
            Err(e) => read_error = Some(e),
        }
        l.pause().await;
    }
    let details: Vec<_> = [stop_error, read_error].into_iter().flatten().collect();
    let details = if details.is_empty() {
        String::new()
    } else {
        format!(": {}", details.join("; "))
    };
    Err(format!(
        "owned profile process {pid_text} did not stop within 15 seconds{details}"
    ))
}

/// `finalizeSafeOpenLifecycle`: `Ok(None)` when the operation did not complete.
async fn finalize(
    l: &impl Launcher,
    id: Option<&Value>,
    s: &Session,
    keep_running: bool,
    completed: bool,
) -> Result<Option<Value>, String> {
    let restore = s.started_by_helper && (!keep_running || !completed);
    if restore {
        let pid = s.owned_pid.unwrap_or_default();
        stop_started(l, id, pid, s.owned_token.as_deref().unwrap_or_default()).await?;
    }
    if !completed {
        return Ok(None);
    }
    let running = l.running().await?;
    let current = find_running(&running, id, "(intermediate value)")?;
    let still_running =
        restore && strict_eq(opt(current, "pid"), s.owned_pid.map(|p| json!(p)).as_ref());
    if still_running {
        let pid = js::string(s.owned_pid.map(|p| json!(p)).as_ref());
        return Err(format!(
            "owned profile process {pid} is still running after restoration"
        ));
    }
    Ok(Some(json!({
        "was_running": s.was_running,
        "started_by_helper": s.started_by_helper,
        "keep_running_requested": keep_running,
        "running_after": current.is_some(),
        "stopped_by_helper": restore,
        "restoration_confirmed": if restore { json!(true) } else { Value::Null },
    })))
}

/// `runSafeOpenLifecycle`: acquire, run `open`, then restore. Returns `open`'s result and the
/// lifecycle report; when both the operation and the restoration fail, both are reported.
pub async fn run(
    l: &impl Launcher,
    id: Option<&Value>,
    headless: bool,
    keep_running: bool,
    open: impl Future<Output = Result<Value, String>>,
) -> Result<(Value, Value), String> {
    let session = acquire(l, id, headless).await?;
    let result = open.await;
    let lifecycle = finalize(l, id, &session, keep_running, result.is_ok()).await;
    match (result, lifecycle) {
        (Err(op), Err(restore)) => Err(format!("{op}; restoration failed: {restore}")),
        (Err(op), _) => Err(op),
        (_, Err(restore)) => Err(restore),
        (Ok(result), Ok(lifecycle)) => Ok((result, lifecycle.unwrap_or(Value::Null))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const TOKEN: &str = "11111111-1111-4111-8111-111111111111";

    /// Replies are taken in order; the last one repeats.
    #[derive(Default)]
    struct Mock {
        running: RefCell<Vec<Result<Value, String>>>,
        health: Option<Value>,
        start: Option<Value>,
        stop: Option<Result<(), (u16, String)>>,
        calls: RefCell<Vec<String>>,
    }

    impl Mock {
        fn log(&self, call: String) {
            self.calls.borrow_mut().push(call);
        }
        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl Launcher for Mock {
        async fn running(&self) -> Result<Value, String> {
            self.log("running".into());
            let mut r = self.running.borrow_mut();
            if r.len() > 1 {
                r.remove(0)
            } else {
                r[0].clone()
            }
        }
        async fn health(&self) -> Result<Value, String> {
            self.log("health".into());
            Ok(self
                .health
                .clone()
                .unwrap_or(json!({"capabilities": [CAPABILITY]})))
        }
        async fn start(&self, headless: bool) -> Result<Value, String> {
            self.log(format!("start headless={headless}"));
            Ok(self.start.clone().unwrap())
        }
        async fn stop_if_launch_instance(
            &self,
            pid: f64,
            token: &str,
        ) -> Result<(), (u16, String)> {
            self.log(format!("stop {pid} {token}"));
            self.stop.clone().unwrap_or(Ok(()))
        }
        async fn pause(&self) {}
    }

    fn mock(running: Vec<Value>) -> Mock {
        Mock {
            running: RefCell::new(running.into_iter().map(Ok).collect()),
            ..Mock::default()
        }
    }

    fn started(cdp: Value) -> Value {
        json!({"pid": 111, "launch_instance_token": TOKEN, "cdp": cdp})
    }

    fn block<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn id() -> Value {
        json!("profile-1")
    }

    async fn ok_run() -> Result<Value, String> {
        Ok(json!({"ok": true}))
    }

    #[test]
    fn reuses_a_running_profile_without_taking_ownership() {
        let m = mock(vec![
            json!([{"profile_id": "profile-1", "pid": 222, "cdp": {"http_url": "http://127.0.0.1:1"}}]),
        ]);
        let (result, lifecycle) = block(run(&m, Some(&id()), false, false, ok_run())).unwrap();
        assert_eq!(result, json!({"ok": true}));
        assert_eq!(
            js::stringify(&lifecycle, false),
            r#"{"was_running":true,"started_by_helper":false,"keep_running_requested":false,"running_after":true,"stopped_by_helper":false,"restoration_confirmed":null}"#
        );
        assert_eq!(m.calls(), ["running", "running"]);
    }

    #[test]
    fn self_started_profile_is_stopped_and_verified() {
        let m = Mock {
            start: Some(started(json!({"http_url": "http://127.0.0.1:2"}))),
            ..mock(vec![json!([])])
        };
        let (_, lifecycle) = block(run(&m, Some(&id()), true, false, ok_run())).unwrap();
        assert_eq!(
            lifecycle,
            json!({"was_running": false, "started_by_helper": true, "keep_running_requested": false,
                   "running_after": false, "stopped_by_helper": true, "restoration_confirmed": true})
        );
        assert_eq!(
            m.calls(),
            [
                "running",
                "health",
                "start headless=true",
                &format!("stop 111 {TOKEN}"),
                "running",
                "running"
            ]
        );
    }

    #[test]
    fn keep_running_skips_the_stop_after_success() {
        let m = Mock {
            start: Some(started(json!({"http_url": "http://127.0.0.1:2"}))),
            ..mock(vec![
                json!([]),
                json!([{"profile_id": "profile-1", "pid": 111}]),
            ])
        };
        let (_, lifecycle) = block(run(&m, Some(&id()), false, true, ok_run())).unwrap();
        assert_eq!(lifecycle["keep_running_requested"], json!(true));
        assert_eq!(lifecycle["running_after"], json!(true));
        assert_eq!(lifecycle["stopped_by_helper"], json!(false));
        assert_eq!(lifecycle["restoration_confirmed"], Value::Null);
        assert!(!m.calls().iter().any(|c| c.starts_with("stop")));
    }

    #[test]
    fn failed_operation_still_stops_even_with_keep_running() {
        let m = Mock {
            start: Some(started(json!({"http_url": "http://127.0.0.1:2"}))),
            ..mock(vec![json!([])])
        };
        let err = block(run(&m, Some(&id()), false, true, async {
            Err("operation failed".to_owned())
        }));
        assert_eq!(err.unwrap_err(), "operation failed");
        // One poll inside the stop, no readback afterwards.
        assert_eq!(m.calls().iter().filter(|c| *c == "running").count(), 2);
        assert!(m.calls().iter().any(|c| c.starts_with("stop")));
    }

    #[test]
    fn capability_is_checked_before_starting() {
        let m = Mock {
            health: Some(json!({"capabilities": []})),
            start: Some(started(json!({"http_url": "x"}))),
            ..mock(vec![json!([])])
        };
        let err = block(acquire(&m, Some(&id()), true)).err().unwrap();
        assert!(err.contains("does not support exact launch-instance ownership"));
        assert_eq!(m.calls(), ["running", "health"]);
    }

    #[test]
    fn start_without_pid_or_token_fails_closed() {
        let m = Mock {
            start: Some(json!({"cdp": {"http_url": "x"}, "launch_instance_token": TOKEN})),
            ..mock(vec![json!([])])
        };
        let err = block(acquire(&m, Some(&id()), false)).err().unwrap();
        assert_eq!(err, "profile profile-1 did not start with a valid PID");
        let m = Mock {
            start: Some(
                json!({"pid": 111, "launch_instance_token": " ", "cdp": {"http_url": "x"}}),
            ),
            ..mock(vec![json!([])])
        };
        let err = block(acquire(&m, Some(&id()), false)).err().unwrap();
        assert_eq!(
            err,
            "profile profile-1 did not start with a launch-instance token"
        );
    }

    #[test]
    fn running_without_cdp_is_not_relaunched() {
        let m = mock(vec![json!([{"profile_id": "profile-1", "cdp": null}])]);
        let err = block(acquire(&m, Some(&id()), false)).err().unwrap();
        assert_eq!(err, "profile profile-1 is running without CDP");
        assert_eq!(m.calls(), ["running"]);
    }

    #[test]
    fn start_without_cdp_is_cleaned_up() {
        let m = Mock {
            start: Some(started(Value::Null)),
            ..mock(vec![json!([])])
        };
        let err = block(acquire(&m, Some(&id()), true)).err().unwrap();
        assert_eq!(err, "profile profile-1 did not start with CDP");
        assert!(m.calls().contains(&format!("stop 111 {TOKEN}")));
    }

    #[test]
    fn cleanup_failure_keeps_the_start_failure_first() {
        let m = Mock {
            start: Some(started(Value::Null)),
            stop: Some(Err((
                409,
                "POST /profiles/profile-1/stop-if-launch-instance → changed".into(),
            ))),
            ..mock(vec![json!([])])
        };
        let err = block(acquire(&m, Some(&id()), true)).err().unwrap();
        assert_eq!(
            err,
            "profile profile-1 did not start with CDP; startup cleanup failed: POST /profiles/profile-1/stop-if-launch-instance → changed"
        );
    }

    #[test]
    fn conflict_is_rethrown_and_joined_with_the_operation_error() {
        let m = Mock {
            start: Some(started(json!({"http_url": "x"}))),
            stop: Some(Err((409, "launch instance changed".into()))),
            ..mock(vec![json!([])])
        };
        let err = block(run(&m, Some(&id()), false, false, ok_run())).unwrap_err();
        assert_eq!(err, "launch instance changed");
        let err = block(run(&m, Some(&id()), false, false, async {
            Err("operation failed".to_owned())
        }));
        assert_eq!(
            err.unwrap_err(),
            "operation failed; restoration failed: launch instance changed"
        );
    }

    #[test]
    fn other_stop_errors_count_only_when_the_process_stays() {
        let gone = Mock {
            stop: Some(Err((500, "HTTP 500".into()))),
            ..mock(vec![json!([])])
        };
        assert_eq!(
            block(stop_started(&gone, Some(&id()), 111.0, TOKEN)),
            Ok(())
        );
        let stuck = Mock {
            stop: Some(Err((500, "POST x → HTTP 500".into()))),
            ..mock(vec![json!([{"profile_id": "profile-1", "pid": 111}])])
        };
        assert_eq!(
            block(stop_started(&stuck, Some(&id()), 111.0, TOKEN)),
            Err(
                "owned profile process 111 did not stop within 15 seconds: POST x → HTTP 500"
                    .into()
            )
        );
        assert_eq!(stuck.calls().iter().filter(|c| *c == "running").count(), 60);
    }

    #[test]
    fn stop_reports_the_last_read_error_and_a_replacement_pid_counts_as_stopped() {
        let m = Mock {
            running: RefCell::new(vec![Ok(json!({}))]),
            ..Mock::default()
        };
        assert_eq!(
            block(stop_started(&m, Some(&id()), 111.0, TOKEN)),
            Err("owned profile process 111 did not stop within 15 seconds: running.find is not a function".into())
        );
        let replaced = mock(vec![json!([{"profile_id": "profile-1", "pid": 112}])]);
        assert_eq!(
            block(stop_started(&replaced, Some(&id()), 111.0, TOKEN)),
            Ok(())
        );
    }

    #[test]
    fn readback_that_still_lists_the_owned_pid_fails_closed() {
        let m = Mock {
            start: Some(started(json!({"http_url": "x"}))),
            // The stop's poll sees it gone; the readback after it does not.
            ..mock(vec![
                json!([]),
                json!([]),
                json!([{"profile_id": "profile-1", "pid": 111}]),
            ])
        };
        let err = block(run(&m, Some(&id()), false, false, ok_run())).unwrap_err();
        assert_eq!(
            err,
            "owned profile process 111 is still running after restoration"
        );
    }

    #[test]
    fn readback_errors_use_the_js_wording() {
        let m = Mock {
            running: RefCell::new(vec![
                Ok(json!([{"profile_id": "profile-1", "cdp": {"http_url": "x"}}])),
                Ok(json!("text")),
            ]),
            ..Mock::default()
        };
        let err = block(run(&m, Some(&id()), false, false, ok_run())).unwrap_err();
        assert_eq!(err, "(intermediate value).find is not a function");
        let m = mock(vec![Value::Null]);
        let err = block(acquire(&m, Some(&id()), false)).err().unwrap();
        assert_eq!(err, "Cannot read properties of null (reading 'find')");
    }
}
