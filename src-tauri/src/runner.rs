//! Running an automation project against a live profile.
//!
//! The minimum an operator actually needs: open a page, wait for something,
//! click and type, carry values between steps, and know honestly whether the
//! run succeeded.
//!
//! Deliberately smaller than upstream's runner. Every block here is one this
//! engine can really perform, and none of them goes through the CDP Motion
//! domain (it answers only on launches with `--shardx-automation`; see
//! `tests/motion_protocol_it.rs`). A block that cannot be honestly executed is
//! not offered at all, rather than offered and quietly doing nothing.
//!
//! The walk follows each block's own `on_done` / `on_fail` branch rather than
//! falling through the list, because that is what the stored project means.

use crate::automation::{Block, Branch, Project};
use crate::cdp;
use crate::errcode;
use crate::traffic;
use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long one step may take before it is called failed. Projects do not
/// carry a per-step timeout yet; when they do, this becomes its default.
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// Pause between attempts when a block's branch says to retry.
const RETRY_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_millis(500)
};

/// A run that branches can, in principle, loop forever. The budget bounds a
/// pass so a bad `Goto` ends as a reported failure instead of a hung launcher.
const MAX_STEPS_PER_PASS: usize = 10_000;

/// A step that fails faster than this tried nothing (no profile, a missing value).
const INSTANT_FAIL: Duration = Duration::from_millis(250);
/// Fast failures before each pause; failures in a row with nothing working
/// between them before the run gives up.
const FAIL_STREAK_PAUSE: u32 = 20;
const FAIL_STREAK_STOP: u32 = 100;
/// Passes in a row that ended at once (quick steps in a long loop) before a pause.
const INSTANT_PASS_STREAK: u32 = 1000;
/// The first pause; a test waits milliseconds, not seconds.
const PAUSE_UNIT: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(1)
};
/// Step results kept in a report. An hours-long run of quick steps would
/// otherwise hold every one of them in memory; the most recent are kept.
const MAX_STEP_REPORTS: usize = 1000;

/// What happened to one attempt at one block.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum StepOutcome {
    Ok,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepReport {
    pub block_id: String,
    pub kind: String,
    /// The operator's own label, so a report reads like their script.
    pub label: String,
    pub outcome: StepOutcome,
    /// 1 on the first try, 2 after one retry, and so on.
    pub attempt: u32,
    pub ms: u64,
    /// Present when the step failed, in the operator's words, not CDP's.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub project_id: String,
    pub profile_id: String,
    /// True only if no step failed and no step stopped the run.
    pub ok: bool,
    /// How many passes actually ran.
    pub passes: u32,
    /// The most recent [`MAX_STEP_REPORTS`] steps.
    pub steps: Vec<StepReport>,
    /// Older steps left out of `steps` to bound its size.
    #[serde(skip_serializing_if = "is_zero")]
    pub steps_dropped: u64,
    pub ms: u64,
    /// Variables as they stood at the end — what an operator reading the
    /// report needs to understand what the run actually saw.
    pub variables: HashMap<String, String>,
    /// Set when the run ended for a reason other than finishing its passes.
    pub stopped_because: Option<String>,
    /// Requests recorded by `stopTraffic`, in the order they were made.
    ///
    /// Counting them into a variable tells an operator how many there were;
    /// only the entries themselves say which ones failed, which is the whole
    /// reason to record traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<crate::traffic::Entry>,
}

/// Where a variable's text came from.
///
/// The distinction that matters is not "which block wrote it" but "who chose
/// the characters". An operator writing `setVariable` chose them. A page,
/// a server, a file on disk or a database row did not -- and a project cannot
/// tell the difference once the value is sitting in a variable, because by
/// then it is just text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The operator typed it, or seeded it when starting the run.
    Operator,
    /// Something outside the project chose it: a page, an HTTP reply, a file,
    /// a database row.
    Outside,
}

/// The name a `{{...}}` placeholder refers to, with the padding an operator
/// may have typed for readability removed.
///
/// One definition, used by both substitution and the provenance check, so the
/// two cannot drift apart.
fn placeholder_name(inner: &str) -> &str {
    inner.trim()
}

/// Every name interpolated by this raw text, in the order written.
///
/// Scans the same way [`Variables::expand`] substitutes: an unterminated or
/// nested-looking `{{` is skipped by both, so neither sees a placeholder the
/// other misses.
fn placeholder_names(raw: &str) -> Vec<String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut names = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
            if let Some(close) = find_close(&chars, i + 2) {
                let inner: String = chars[i + 2..close].iter().collect();
                names.push(placeholder_name(&inner).to_string());
                i = close + 2;
                continue;
            }
        }
        i += 1;
    }
    names
}

/// Values carried between steps. Text params interpolate `{{name}}`.
///
/// Each value remembers its [`Origin`] so a step that would turn text into
/// running code can refuse text the project did not write. See
/// [`Variables::outside_names_in`].
#[derive(Debug, Default, Clone)]
pub struct Variables {
    values: HashMap<String, String>,
    /// Names whose current value came from outside the project.
    ///
    /// Absence means [`Origin::Operator`]: seeded variables are the operator's
    /// own, so an empty set is the correct starting state.
    outside: std::collections::HashSet<String>,
}

impl Variables {
    pub fn new(seed: HashMap<String, String>) -> Self {
        Self {
            values: seed,
            outside: std::collections::HashSet::new(),
        }
    }

    /// Record a value the operator's own project chose.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.values.insert(name.to_string(), value.into());
        // Writing a fresh operator value clears any earlier outside mark:
        // the name now holds text the project chose.
        self.outside.remove(name);
    }

    /// Record a value chosen by a page, a server, a file or a database.
    ///
    /// Kept separate from [`Variables::set`] so that adding a block which
    /// reads the outside world is a decision someone makes on purpose, rather
    /// than something that happens by calling the obvious method.
    pub fn set_from_outside(&mut self, name: &str, value: impl Into<String>) {
        self.values.insert(name.to_string(), value.into());
        self.outside.insert(name.to_string());
    }

    /// Which outside-sourced names this raw (unexpanded) text interpolates.
    ///
    /// The *raw* parameter is searched, never the expanded one: after
    /// substitution the value is indistinguishable from text the operator
    /// typed, which is exactly the confusion being guarded against.
    pub fn outside_names_in(&self, raw: &str) -> Vec<String> {
        // Read the placeholders exactly the way `expand` reads them. Asking a
        // different question here than the one substitution asks is how a
        // guard grows a hole: `{{ name }}` interpolates, so it must also be
        // seen to interpolate.
        let mut found: Vec<String> = placeholder_names(raw)
            .into_iter()
            .filter(|name| self.outside.contains(name))
            .collect();
        found.sort();
        found.dedup();
        found
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn into_inner(self) -> HashMap<String, String> {
        self.values
    }

    /// Replace every `{{name}}` with its value. An unknown name is left
    /// exactly as written: a step that types a literal `{{token}}` into a
    /// field is a visible bug, whereas typing an empty string silently
    /// submits a form with a missing value.
    pub fn expand(&self, text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
                if let Some(close) = find_close(&chars, i + 2) {
                    let name: String = chars[i + 2..close].iter().collect();
                    match self.values.get(placeholder_name(&name)) {
                        Some(v) => out.push_str(v),
                        None => {
                            out.push_str("{{");
                            out.push_str(&name);
                            out.push_str("}}");
                        }
                    }
                    i = close + 2;
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        out
    }
}

fn find_close(chars: &[char], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 1 < chars.len() {
        if chars[i] == '}' && chars[i + 1] == '}' {
            return Some(i);
        }
        // A newline inside a placeholder means it was never a placeholder.
        if chars[i] == '\n' {
            return None;
        }
        i += 1;
    }
    None
}

/// The block kinds this build can really perform.
pub fn supported_kinds() -> &'static [&'static str] {
    &[
        "navigate",
        "openTab",
        "waitForNewTab",
        "switchTab",
        "closeTab",
        "wait",
        "waitForSelector",
        "click",
        "type",
        "scrollIntoView",
        "selectOption",
        "pressKey",
        "setVariable",
        "readText",
        "assert",
        "evaluate",
        "recordTraffic",
        "stopTraffic",
        "assertRequest",
        "httpOpen",
        "httpRequest",
        "httpClose",
        "readFile",
        "writeFile",
        "appendFile",
        "fileExists",
        "deleteFile",
        "dbExecute",
        "dbQuery",
    ]
}

/// Check a project before running it, so an operator learns about an unknown
/// block while editing rather than half way through a run.
pub fn unsupported_blocks(project: &Project) -> Vec<(String, String)> {
    project
        .blocks
        .iter()
        .filter(|b| b.enabled && !supported_kinds().contains(&b.kind.as_str()))
        .map(|b| (b.id.clone(), b.kind.clone()))
        .collect()
}

/// Blocks that drive the page, and so need a browser attached.
///
/// Everything else -- HTTP calls, files, variables -- runs without one, so a
/// project that never touches a page should not have to start a browser to
/// do its work.
fn needs_browser(kind: &str) -> bool {
    matches!(
        kind,
        "navigate"
            | "openTab"
            | "waitForNewTab"
            | "switchTab"
            | "closeTab"
            | "waitForSelector"
            | "click"
            | "type"
            | "scrollIntoView"
            | "selectOption"
            | "pressKey"
            | "readText"
            | "assert"
            | "evaluate"
            | "recordTraffic"
            | "stopTraffic"
            | "assertRequest"
    )
}

fn drives_a_page(project: &Project) -> bool {
    project
        .blocks
        .iter()
        .any(|b| b.enabled && needs_browser(&b.kind))
}

/// Run a whole project against a profile.
///
/// A project with page blocks needs the profile running and attached
/// (`cdp::attach`) first: starting browsers is the launcher's job, and a
/// runner that started them too would race the launcher's own bookkeeping.
/// A project made only of HTTP, file and variable blocks needs no browser and
/// is allowed to run without one.
pub async fn run(
    project: &Project,
    profile_id: &str,
    seed: HashMap<String, String>,
) -> Result<RunReport> {
    if drives_a_page(project) && !cdp::is_attached(profile_id) {
        return Err(anyhow!(crate::errcode::code(
            "runner.profileNotAttachedForProject"
        )));
    }
    let unknown = unsupported_blocks(project);
    if let Some((id, kind)) = unknown.first() {
        // Refuse rather than skip: a run that quietly omits a step reports a
        // success the operator did not get.
        return Err(anyhow!(crate::errcode::code_with(
            "runner.blockKindUnsupported",
            &[("kind", &format!("{kind:?}")), ("id", id)]
        )));
    }

    let started = Instant::now();
    let mut vars = Variables::new(seed);
    let mut state = RunState::default();
    // Noted before the first step: a click can open its tab before the wait
    // for it begins.
    if project
        .blocks
        .iter()
        .any(|b| b.enabled && b.kind == "waitForNewTab")
    {
        state.known_tabs = cdp::tabs(profile_id)
            .await?
            .into_iter()
            .map(|t| t.id)
            .collect();
    }
    let mut steps: VecDeque<StepReport> = VecDeque::new();
    let mut steps_dropped = 0u64;
    let mut stopped_because: Option<String> = None;
    let mut failed_any = false;
    let mut passes = 0u32;
    // Fast failures in a row with nothing working between them.
    let mut instant_fails = 0u32;
    // Fast failures since the last slow step; quick steps that work do not reset it.
    let mut idle_fails = 0u32;
    let mut instant_passes = 0u32;

    // loops == 0 means "until the hours are up"; anything else is a count.
    let deadline = if project.run.loops == 0 && project.run.hours > 0.0 {
        Some(Instant::now() + Duration::from_secs_f64(project.run.hours.min(8760.0) * 3600.0))
    } else {
        None
    };
    let max_passes = if project.run.loops == 0 {
        u32::MAX
    } else {
        project.run.loops
    };
    if project.run.loops == 0 && deadline.is_none() {
        return Err(anyhow!(crate::errcode::code("runner.projectLoopsForever")));
    }

    let within_deadline = |pause: Duration| {
        deadline.map_or(pause, |end| {
            pause.min(end.saturating_duration_since(Instant::now()))
        })
    };

    'passes: while passes < max_passes {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
        }
        passes += 1;
        let pass_began = Instant::now();

        let mut cursor = start_index(project);
        let mut budget = MAX_STEPS_PER_PASS;

        while let Some(index) = cursor {
            let Some(block) = project.blocks.get(index) else {
                break;
            };
            if budget == 0 {
                stopped_because = Some(format!(
                    "the run took more than {MAX_STEPS_PER_PASS} steps in one pass — check the branches for a loop"
                ));
                failed_any = true;
                break 'passes;
            }
            budget -= 1;

            if !block.enabled {
                cursor = Some(index + 1);
                continue;
            }
            if let Some(end) = deadline {
                if Instant::now() >= end {
                    stopped_because = Some("the time limit ran out".into());
                    break 'passes;
                }
            }

            // Retry lives on the branch, so the attempt loop is here.
            let mut attempt = 0u32;
            let branch = loop {
                attempt += 1;
                let step_started = Instant::now();
                let result = perform(block, profile_id, &mut vars, &mut state).await;
                let took = step_started.elapsed();
                let ms = took.as_millis() as u64;
                let failed = result.is_err();
                instant_fails = if failed && took < INSTANT_FAIL {
                    instant_fails + 1
                } else {
                    0
                };
                // Paced even when quick steps work in between: only a slow
                // step means the project is doing something.
                // No pause before a stop, and none past the time limit.
                if let Some(pause) =
                    pace(&mut idle_fails, failed, took).filter(|_| instant_fails < FAIL_STREAK_STOP)
                {
                    tokio::time::sleep(within_deadline(pause)).await;
                }

                match result {
                    Ok(()) => {
                        push_step(
                            &mut steps,
                            &mut steps_dropped,
                            StepReport {
                                block_id: block.id.clone(),
                                kind: block.kind.clone(),
                                label: block.label.clone(),
                                outcome: StepOutcome::Ok,
                                attempt,
                                ms,
                                error: None,
                            },
                        );
                        break block.on_done.clone();
                    }
                    Err(e) => {
                        push_step(
                            &mut steps,
                            &mut steps_dropped,
                            StepReport {
                                block_id: block.id.clone(),
                                kind: block.kind.clone(),
                                label: block.label.clone(),
                                outcome: StepOutcome::Failed,
                                attempt,
                                ms,
                                error: Some(format!("{e:#}")),
                            },
                        );
                        match &block.on_fail {
                            // Retry(n) means n more tries after the first.
                            Branch::Retry(n) if attempt <= *n => {
                                // A retry waits before it tries again, so it
                                // is not a spin: polling until an endpoint
                                // answers must not stop or pace the run.
                                instant_fails = 0;
                                idle_fails = 0;
                                tokio::time::sleep(RETRY_DELAY).await;
                                continue;
                            }
                            // Out of retries: carry on rather than strand the
                            // run on a branch that no longer applies.
                            Branch::Retry(_) => {
                                failed_any = true;
                                break Branch::Next;
                            }
                            other => {
                                failed_any = true;
                                break other.clone();
                            }
                        }
                    }
                }
            };

            if instant_fails >= FAIL_STREAK_STOP {
                stopped_because = Some(format!(
                    "{instant_fails} steps in a row failed at once, the last at step {} — check where each step goes when it fails",
                    block.id
                ));
                failed_any = true;
                break 'passes;
            }

            match branch {
                Branch::Next => cursor = Some(index + 1),
                Branch::Stop => {
                    stopped_because = Some(format!("step {} stopped the run", block.id));
                    break 'passes;
                }
                Branch::EndPass => break,
                Branch::Goto(ref id) => {
                    // A goto to a deleted step behaves as Next, so removing a
                    // block cannot strand a run.
                    cursor = match project.blocks.iter().position(|b| &b.id == id) {
                        Some(target) => Some(target),
                        None => Some(index + 1),
                    };
                }
                // Retry on success has no meaning; treat it as falling through
                // rather than repeating a step that already worked.
                Branch::Retry(_) => cursor = Some(index + 1),
            }
        }

        instant_passes = if pass_began.elapsed() < INSTANT_FAIL {
            instant_passes + 1
        } else {
            0
        };
        if let Some(pause) = instant_pass_pause(instant_passes) {
            tokio::time::sleep(within_deadline(pause)).await;
        }
    }

    // Cookies are an identity, and a session left open would hand the next
    // run whatever this one logged into. Closing is safe to call blind.
    if state.http_open {
        crate::http_session::close(profile_id);
    }

    Ok(RunReport {
        project_id: project.id.clone(),
        profile_id: profile_id.to_string(),
        ok: !failed_any && stopped_because.is_none(),
        passes,
        steps: steps.into(),
        steps_dropped,
        ms: started.elapsed().as_millis() as u64,
        variables: vars.into_inner(),
        stopped_because,
        requests: state.recorded,
    })
}

/// Stands for the profile's two-factor code in the text of a `type` step, and
/// nowhere else: a code in a variable or a request would reach the run report,
/// the caller of the API or another site.
const TWO_FACTOR_VARIABLE: &str = "2fa_code";

/// A field's own setter can throw what it was given, so the page's words about a
/// step that typed a code stay out of the report.
fn typing_error(error: anyhow::Error, has_code: bool, selector: &str) -> anyhow::Error {
    if !has_code {
        return error;
    }
    anyhow!(errcode::code_with(
        "runner.typeCodeFailed",
        &[("selector", selector)]
    ))
}

/// The text of a `type` step that asks for the two-factor code, None for others.
fn text_with_code(block: &Block, profile_id: &str, vars: &Variables) -> Result<Option<String>> {
    let raw = block.params.get("text").and_then(|v| v.as_str());
    let names = placeholder_names(raw.unwrap_or_default());
    if !names.iter().any(|name| name == TWO_FACTOR_VARIABLE) {
        return Ok(None);
    }
    let mut vars = vars.clone();
    vars.set(
        TWO_FACTOR_VARIABLE,
        crate::two_factor::code(profile_id)?.code,
    );
    param_text(block, "text", &vars).map(Some)
}

/// Keeps the most recent [`MAX_STEP_REPORTS`] steps and counts the rest.
fn push_step(steps: &mut VecDeque<StepReport>, dropped: &mut u64, step: StepReport) {
    if steps.len() == MAX_STEP_REPORTS {
        steps.pop_front();
        *dropped += 1;
    }
    steps.push_back(step);
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Counts a finished step; a pause once fast failures pile up with nothing
/// slow between them.
fn pace(idle_fails: &mut u32, failed: bool, took: Duration) -> Option<Duration> {
    if took >= INSTANT_FAIL {
        *idle_fails = 0;
        return None;
    }
    if !failed {
        return None;
    }
    *idle_fails += 1;
    idle_pause(*idle_fails)
}

/// Every 20 fast failures with nothing slow between them a pause of 1, 2, 4,
/// then 8 s each time.
fn idle_pause(n: u32) -> Option<Duration> {
    (n > 0 && n.is_multiple_of(FAIL_STREAK_PAUSE))
        .then(|| PAUSE_UNIT * (1 << (n / FAIL_STREAK_PAUSE - 1).min(3)))
}

/// Every 1000 instant passes in a row a short pause: the steps work, so it
/// never stops.
fn instant_pass_pause(n: u32) -> Option<Duration> {
    (n > 0 && n.is_multiple_of(INSTANT_PASS_STREAK)).then_some(PAUSE_UNIT)
}

/// Where a pass begins: the project's chosen start block, or the first one.
fn start_index(project: &Project) -> Option<usize> {
    if project.blocks.is_empty() {
        return None;
    }
    if project.run.start.is_empty() {
        return Some(0);
    }
    // A start id pointing at a deleted block falls back to the top rather
    // than running nothing at all and calling that a success.
    project
        .blocks
        .iter()
        .position(|b| b.id == project.run.start)
        .or(Some(0))
}

/// A string parameter, expanded, or an error naming what is missing.
/// Read a block's SQL parameters.
///
/// Placeholders are expanded inside string parameters, so a project can bind
/// a value an earlier block found, but the result is still *bound* rather
/// than pasted into the statement.
/// Refuse SQL that splices outside text into the statement itself.
///
/// The `params` list already exists for this and binds properly, so the fix
/// is a rewrite rather than a restriction: `WHERE name = {{scraped}}` becomes
/// `WHERE name = ?` with `scraped` in `params`.
fn refuse_outside_sql(raw_sql: &str, vars: &Variables) -> Result<()> {
    let borrowed = vars.outside_names_in(raw_sql);
    if borrowed.is_empty() {
        return Ok(());
    }
    Err(anyhow!(
        "this SQL builds the statement out of {}, which came from outside the \
         project — put a ? in the statement and pass the value in \"params\", \
         where it is bound instead of parsed",
        borrowed
            .iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn db_params(block: &Block, vars: &Variables) -> Result<Vec<serde_json::Value>> {
    let Some(raw) = block.params.get("params") else {
        return Ok(Vec::new());
    };

    // Written by hand in the editor, so it arrives as a JSON string there and
    // as an array over the API.
    let list = match raw {
        serde_json::Value::Array(items) => items.clone(),
        serde_json::Value::String(text) => {
            if text.trim().is_empty() {
                return Ok(Vec::new());
            }

            // Parse the array before substituting anything. A scraped value
            // holding a quote would otherwise close its own string and could
            // add or drop an element, binding values to the wrong columns.
            // Only if the text is not an array on its own is it expanded
            // first, which is how a whole array held in one variable works.
            match serde_json::from_str::<Vec<serde_json::Value>>(text) {
                Ok(list) => list,
                Err(_) => {
                    let expanded = vars.expand(text);
                    if expanded.trim().is_empty() {
                        return Ok(Vec::new());
                    }
                    serde_json::from_str::<Vec<serde_json::Value>>(&expanded)
                        .context(errcode::code("runner.paramsNotArray"))?
                }
            }
        }
        other => {
            return Err(anyhow!(
                "{}",
                errcode::code_with("runner.paramsWrongType", &[("other", &other.to_string())])
            ))
        }
    };

    Ok(list
        .into_iter()
        .map(|value| match value {
            serde_json::Value::String(s) => serde_json::Value::String(vars.expand(&s)),
            other => other,
        })
        .collect())
}

fn param_text(block: &Block, name: &str, vars: &Variables) -> Result<String> {
    let raw = block
        .params
        .get(name)
        .and_then(|v| v.as_str())
        .with_context(|| {
            errcode::code_with(
                "runner.blockNeedsField",
                &[("kind", &block.kind.to_string()), ("field", name)],
            )
        })?;
    Ok(vars.expand(raw))
}

/// What a run carries between blocks besides its variables.
///
/// The recorder has to outlive the block that started it -- that is the whole
/// point of a separate stop block -- so it lives here rather than in
/// `perform`.
#[derive(Default)]
struct RunState {
    traffic: Option<traffic::Recorder>,
    /// Requests handed over by `stopTraffic`, kept for the run report.
    recorded: Vec<traffic::Entry>,
    /// Whether an `httpOpen` block opened a session this run.
    ///
    /// Tracked so a run that ends without reaching its `httpClose` -- because
    /// a step failed, or the project simply forgot one -- does not leave a
    /// logged-in session behind for the next run to inherit.
    http_open: bool,
    /// Tabs open when the run began, or already taken by one of its steps.
    known_tabs: HashSet<String>,
    /// Tabs the run left, oldest first: `closeTab` goes back to the last one.
    left_tabs: Vec<String>,
}

async fn perform(
    block: &Block,
    profile_id: &str,
    vars: &mut Variables,
    state: &mut RunState,
) -> Result<()> {
    match block.kind.as_str() {
        "navigate" => {
            let url = param_text(block, "url", vars)?;
            navigate(profile_id, &url).await
        }

        "openTab" => {
            let created = cdp::browser_call(
                profile_id,
                "Target.createTarget",
                // In front, it could raise a minimized window.
                json!({ "url": "about:blank", "background": true }),
            )
            .await?;
            let tab = created
                .get("targetId")
                .and_then(|v| v.as_str())
                .context(errcode::code("cdp.attachToPageFailed"))?;
            go_to_tab(profile_id, tab, state).await?;
            match optional_text(block, "url", vars) {
                Some(url) => navigate(profile_id, &url).await,
                None => Ok(()),
            }
        }

        "waitForNewTab" => {
            let deadline = Instant::now() + STEP_TIMEOUT;
            loop {
                let fresh = cdp::tabs(profile_id)
                    .await?
                    .into_iter()
                    .find(|t| !state.known_tabs.contains(&t.id));
                if let Some(tab) = fresh {
                    return go_to_tab(profile_id, &tab.id, state).await;
                }
                if Instant::now() >= deadline {
                    return Err(anyhow!(errcode::code_with(
                        "runner.noNewTab",
                        &[("seconds", &STEP_TIMEOUT.as_secs().to_string())]
                    )));
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }

        "switchTab" => {
            let url = optional_text(block, "urlContains", vars);
            let title = optional_text(block, "titleContains", vars);
            if url.is_none() && title.is_none() {
                return Err(anyhow!(errcode::code("runner.switchTabNeedsMatch")));
            }
            let deadline = Instant::now() + STEP_TIMEOUT;
            loop {
                let tabs = cdp::tabs(profile_id).await?;
                let current = cdp::current_tab(profile_id);
                if let Some(tab) =
                    pick_tab(&tabs, current.as_deref(), url.as_deref(), title.as_deref())
                {
                    return go_to_tab(profile_id, &tab.id, state).await;
                }
                if Instant::now() >= deadline {
                    let wanted: Vec<String> = [url, title].into_iter().flatten().collect();
                    return Err(anyhow!(errcode::code_with(
                        "runner.noTabMatched",
                        &[
                            ("wanted", &wanted.join(", ")),
                            ("seconds", &STEP_TIMEOUT.as_secs().to_string())
                        ]
                    )));
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }

        "closeTab" => {
            let current = cdp::current_tab(profile_id).context(errcode::code("cdp.tabClosed"))?;
            let mut others = cdp::tabs(profile_id).await?;
            others.retain(|t| t.id != current);
            state
                .left_tabs
                .retain(|id| others.iter().any(|t| &t.id == id));
            // Closing the last tab closes the browser.
            let back = state
                .left_tabs
                .pop()
                .or_else(|| others.first().map(|t| t.id.clone()))
                .context(errcode::code("runner.lastTab"))?;
            use_tab(profile_id, &back, state).await?;
            cdp::browser_call(
                profile_id,
                "Target.closeTarget",
                json!({ "targetId": current }),
            )
            .await?;
            // The browser answers before the tab is gone, and the next
            // switchTab must not find it.
            let deadline = Instant::now() + STEP_TIMEOUT;
            while cdp::tabs(profile_id).await?.iter().any(|t| t.id == current) {
                if Instant::now() >= deadline {
                    return Err(anyhow!(errcode::code("runner.tabStayedOpen")));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        }

        "wait" => {
            // A number, or text that holds one once expanded, so a delay can
            // come from a variable: `{{delay}}` after a setVariable (#66).
            let ms = match block.params.get("ms") {
                Some(serde_json::Value::String(_)) => param_text(block, "ms", vars)?
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite() && *n >= 0.0)
                    .map(|n| n as u64),
                Some(v) => v.as_u64(),
                None => None,
            }
            .context(errcode::code_with(
                "runner.blockNeedsField",
                &[("kind", "wait"), ("field", "ms")],
            ))?;
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(())
        }

        "waitForSelector" => {
            let selector = param_text(block, "selector", vars)?;
            wait_for_selector(profile_id, &selector).await
        }

        "click" => {
            let selector = param_text(block, "selector", vars)?;
            wait_for_selector(profile_id, &selector).await?;
            // Click through the page's own event path rather than synthesising
            // coordinates: an element under a sticky header is still the
            // element the operator picked. Sent as a user's gesture, or the
            // popup blocker stops the tab the click was meant to open.
            let v = evaluate_as(
                true,
                profile_id,
                &format!(
                    "(() => {{ const el = document.querySelector({}); \
                     if (!el) return 'missing'; \
                     el.scrollIntoView({{block:'center'}}); el.click(); return 'ok'; }})()",
                    js_string(&selector)
                ),
            )
            .await?;
            if v.as_str() == Some("ok") {
                Ok(())
            } else {
                Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.clickNoMatch", &[("selector", &selector)])
                ))
            }
        }

        "type" => {
            let selector = param_text(block, "selector", vars)?;
            let text = param_text(block, "text", vars)?;
            wait_for_selector(profile_id, &selector).await?;
            // After the wait, which can outlast a code.
            let code = text_with_code(block, profile_id, vars)?;
            let has_code = code.is_some();
            let text = code.unwrap_or(text);
            // Set the value through the prototype setter, then fire the events
            // a framework listens for: assigning `.value` alone leaves React
            // and Vue believing the field is still empty.
            let v = evaluate(
                profile_id,
                &format!(
                    "(() => {{ const el = document.querySelector({}); \
                     if (!el) return 'missing'; el.focus(); \
                     const d = Object.getOwnPropertyDescriptor(el.constructor.prototype,'value'); \
                     if (d && d.set) d.set.call(el, {}); else el.value = {}; \
                     el.dispatchEvent(new Event('input', {{bubbles:true}})); \
                     el.dispatchEvent(new Event('change', {{bubbles:true}})); \
                     return 'ok'; }})()",
                    js_string(&selector),
                    js_string(&text),
                    js_string(&text)
                ),
            )
            .await
            .map_err(|e| typing_error(e, has_code, &selector))?;
            if v.as_str() == Some("ok") {
                Ok(())
            } else {
                Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.typeNoMatch", &[("selector", &selector)])
                ))
            }
        }

        "scrollIntoView" => {
            let selector = param_text(block, "selector", vars)?;
            wait_for_selector(profile_id, &selector).await?;
            // Scroll through the element the operator picked rather than a
            // pixel offset: a lazily-loaded list or a sticky header moves the
            // target, and asking the element to reveal itself survives both.
            let v = evaluate(
                profile_id,
                &format!(
                    "(() => {{ const el = document.querySelector({}); \
                     if (!el) return 'missing'; \
                     el.scrollIntoView({{block:'center', inline:'center', behavior:'instant'}}); \
                     return 'ok'; }})()",
                    js_string(&selector)
                ),
            )
            .await?;
            if v.as_str() == Some("ok") {
                Ok(())
            } else {
                Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.scrollNoMatch", &[("selector", &selector)])
                ))
            }
        }

        "selectOption" => {
            let selector = param_text(block, "selector", vars)?;
            let value = param_text(block, "value", vars)?;
            select_option(profile_id, &selector, &value).await
        }

        "pressKey" => {
            let key = param_text(block, "key", vars)?;
            // An empty box is a field the operator forgot, not an unknown key:
            // report it the same way every other block reports a missing field.
            if key.trim().is_empty() {
                return Err(anyhow!(
                    "{}",
                    errcode::code_with(
                        "runner.blockNeedsField",
                        &[("kind", "pressKey"), ("field", "key")]
                    )
                ));
            }
            // Map the name before touching the page, so an unknown key is a
            // clear failure rather than a dispatched event that does nothing.
            let Some(events) = key_events(&key) else {
                return Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.pressKeyUnknownKey", &[("key", &key)])
                ));
            };
            // Focus a specific element first when asked, so the key lands in the
            // field the operator meant. A wrapper that cannot take focus would
            // send the key to the body or the previous field, so a focus that
            // did not take is a failed step rather than a silent misfire.
            if let Some(raw) = block.params.get("selector").and_then(|v| v.as_str()) {
                let selector = vars.expand(raw);
                if !selector.is_empty() {
                    wait_for_selector(profile_id, &selector).await?;
                    let focused = evaluate(
                        profile_id,
                        &format!(
                            "(() => {{ const el = document.querySelector({}); \
                             if (!el) return 'missing'; el.focus(); \
                             return (document.activeElement === el \
                             || el.contains(document.activeElement)) ? 'ok' : 'unfocusable'; }})()",
                            js_string(&selector)
                        ),
                    )
                    .await?;
                    if focused.as_str() != Some("ok") {
                        return Err(anyhow!(
                            "{}",
                            errcode::code_with(
                                "runner.pressKeyNoFocus",
                                &[("selector", &selector)]
                            )
                        ));
                    }
                }
            }
            for event in events {
                cdp::page_call(profile_id, "Input.dispatchKeyEvent", event).await?;
            }
            Ok(())
        }

        "setVariable" => {
            let name = block
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .context(errcode::code_with(
                    "runner.blockNeedsField",
                    &[("kind", "setVariable"), ("field", "name")],
                ))?
                .to_string();
            // Copying carries the origin with it. Without this, one
            // `setVariable` launders a page's text into an operator-owned
            // name and the guard at the sink sees nothing to object to.
            let raw = block
                .params
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let value = vars.expand(raw);
            if vars.outside_names_in(raw).is_empty() {
                vars.set(&name, value);
            } else {
                vars.set_from_outside(&name, value);
            }
            Ok(())
        }

        "readText" => {
            let selector = param_text(block, "selector", vars)?;
            let into = block
                .params
                .get("into")
                .and_then(|v| v.as_str())
                .context(errcode::code_with(
                    "runner.blockNeedsField",
                    &[("kind", "readText"), ("field", "into")],
                ))?
                .to_string();
            wait_for_selector(profile_id, &selector).await?;
            let v = evaluate(profile_id, &read_text_expr(&selector)).await?;
            match v.as_str() {
                Some(text) => {
                    vars.set_from_outside(&into, text.trim());
                    Ok(())
                }
                None => Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.readNoMatch", &[("selector", &selector)])
                )),
            }
        }

        "assert" => {
            let selector = param_text(block, "selector", vars)?;
            let expected = param_text(block, "expected", vars)?;
            wait_for_selector(profile_id, &selector).await?;
            let v = evaluate(profile_id, &read_text_expr(&selector)).await?;
            let seen = v.as_str().unwrap_or_default();
            if seen.contains(&expected) {
                Ok(())
            } else {
                // Quote both sides: "expected X, saw Y" is the whole reason
                // the operator opens the report.
                Err(anyhow!(crate::errcode::code_with(
                    "runner.selectorTextMismatch",
                    &[
                        ("selector", &selector),
                        ("expected", &format!("{expected:?}")),
                        ("seen", &format!("{:?}", seen.trim()))
                    ]
                )))
            }
        }

        // Traffic recording. Split into start and stop blocks on purpose: what
        // an operator wants to assert on is usually the requests one action
        // provoked, not every request the profile made all run.
        "recordTraffic" => {
            if state.traffic.is_some() {
                // Silently restarting would throw away what was recorded so
                // far, and the operator would be asserting against a window
                // they did not mean.
                return Err(anyhow!(crate::errcode::code(
                    "runner.trafficAlreadyRecording"
                )));
            }
            state.traffic = Some(traffic::Recorder::start(profile_id).await?);
            Ok(())
        }

        "stopTraffic" => {
            let recorder = state
                .traffic
                .take()
                .context(errcode::code("runner.notRecording"))?;
            let dropped = recorder.dropped();
            let entries = recorder.stop().await;
            if let Some(name) = block.params.get("into").and_then(|v| v.as_str()) {
                vars.set(name, entries.len().to_string());
            }
            state.recorded.extend(entries.iter().cloned());
            if dropped > 0 {
                // Report rather than fail: the requests that were recorded are
                // still true, and a run that failed here would be failing for
                // something the page did, not something the project got wrong.
                vars.set("traffic_dropped", dropped.to_string());
            }
            Ok(())
        }

        "assertRequest" => {
            let recorder = state
                .traffic
                .as_ref()
                .context(errcode::code("runner.notRecording"))?;
            let url_part = param_text(block, "urlContains", vars)?;
            let entries = recorder.entries();
            let matched: Vec<_> = entries
                .iter()
                .filter(|e| e.url.contains(&url_part))
                .collect();

            if matched.is_empty() {
                return Err(anyhow!(crate::errcode::code_with(
                    "runner.noRequestMatched",
                    &[
                        ("urlPart", &format!("{url_part:?}")),
                        ("recorded", &entries.len().to_string())
                    ]
                )));
            }

            // Default to demanding a request that worked: "the page called the
            // login endpoint" is nearly always meant as "and it did not 500".
            let require_ok = block
                .params
                .get("mustSucceed")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if require_ok && matched.iter().all(|e| e.failed()) {
                let worst = matched
                    .iter()
                    .find_map(|e| e.error.clone())
                    .or_else(|| {
                        matched
                            .iter()
                            .find_map(|e| e.status.map(|s| format!("HTTP {s}")))
                    })
                    .unwrap_or_else(|| crate::errcode::code("runner.requestNeverReturned"));
                return Err(anyhow!(crate::errcode::code_with(
                    "runner.everyMatchingRequestFailed",
                    &[("urlPart", &format!("{url_part:?}")), ("worst", &worst)]
                )));
            }
            if let Some(name) = block.params.get("into").and_then(|v| v.as_str()) {
                vars.set(name, matched.len().to_string());
            }
            Ok(())
        }

        "httpOpen" => {
            crate::http_session::open(profile_id).await?;
            state.http_open = true;
            Ok(())
        }

        "httpRequest" => {
            let url = param_text(block, "url", vars)?;
            let method = block
                .params
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET");

            // Headers and body are the places credentials appear, so both go
            // through variable expansion and neither is logged here.
            let mut headers = std::collections::HashMap::new();
            if let Some(map) = block.params.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in map {
                    if let Some(s) = v.as_str() {
                        headers.insert(k.clone(), vars.expand(s));
                    }
                }
            }
            let body = block
                .params
                .get("body")
                .and_then(|v| v.as_str())
                .map(|s| vars.expand(s));

            let reply =
                crate::http_session::request(profile_id, method, &url, &headers, body.as_deref())
                    .await?;

            if let Some(name) = block.params.get("into").and_then(|v| v.as_str()) {
                vars.set_from_outside(name, reply.body.clone());
            }
            if let Some(name) = block.params.get("statusInto").and_then(|v| v.as_str()) {
                vars.set(name, reply.status.to_string());
            }

            // A status check is opt-in: polling an endpoint until it stops
            // returning 404 is a normal thing for a project to do.
            let expect_ok = block
                .params
                .get("mustSucceed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if expect_ok && !(200..300).contains(&reply.status) {
                return Err(anyhow!(crate::errcode::code_with(
                    "runner.httpStatusNotSuccess",
                    &[
                        ("method", method),
                        ("url", &url),
                        ("status", &reply.status.to_string())
                    ]
                )));
            }
            Ok(())
        }

        "httpClose" => {
            if !crate::http_session::close(profile_id) {
                return Err(anyhow!(crate::errcode::code("runner.noHttpSessionOpen")));
            }
            state.http_open = false;
            Ok(())
        }

        "readFile" => {
            let path = param_text(block, "path", vars)?;
            let contents = crate::files::read(&path)?;
            let name =
                block
                    .params
                    .get("into")
                    .and_then(|v| v.as_str())
                    .context(errcode::code_with(
                        "runner.blockNeedsField",
                        &[("kind", "readFile"), ("field", "into")],
                    ))?;
            vars.set_from_outside(name, contents);
            Ok(())
        }

        "writeFile" => {
            let path = param_text(block, "path", vars)?;
            let contents = param_text(block, "contents", vars)?;
            crate::files::write(&path, &contents)
        }

        "appendFile" => {
            let path = param_text(block, "path", vars)?;
            let contents = param_text(block, "contents", vars)?;
            crate::files::append(&path, &contents)
        }

        "fileExists" => {
            let path = param_text(block, "path", vars)?;
            let found = crate::files::exists(&path)?;
            if let Some(name) = block.params.get("into").and_then(|v| v.as_str()) {
                vars.set(name, found.to_string());
            }
            // Opt-in so this can be used both to branch and to assert.
            let required = block
                .params
                .get("mustExist")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if required && !found {
                return Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.pathOutsideWorkspace", &[("path", &path)])
                ));
            }
            Ok(())
        }

        "deleteFile" => {
            let path = param_text(block, "path", vars)?;
            crate::files::remove(&path)
        }

        "dbExecute" => {
            let database = param_text(block, "database", vars)?;
            let raw_sql =
                block
                    .params
                    .get("sql")
                    .and_then(|v| v.as_str())
                    .context(errcode::code_with(
                        "runner.blockNeedsField",
                        &[("kind", "dbExecute"), ("field", "sql")],
                    ))?;
            refuse_outside_sql(raw_sql, vars)?;
            let sql = vars.expand(raw_sql);
            let params = db_params(block, vars)?;
            let changed = crate::db::execute(&database, &sql, &params)?;
            if let Some(name) = block.params.get("into").and_then(|v| v.as_str()) {
                vars.set(name, changed.to_string());
            }
            Ok(())
        }

        "dbQuery" => {
            let database = param_text(block, "database", vars)?;
            let raw_sql =
                block
                    .params
                    .get("sql")
                    .and_then(|v| v.as_str())
                    .context(errcode::code_with(
                        "runner.blockNeedsField",
                        &[("kind", "dbQuery"), ("field", "sql")],
                    ))?;
            refuse_outside_sql(raw_sql, vars)?;
            let sql = vars.expand(raw_sql);
            let params = db_params(block, vars)?;
            let rows = crate::db::query(&database, &sql, &params)?;

            // Two shapes, because projects want two different things: the
            // whole result to write out or pass on, and a single field to
            // branch on without parsing JSON in an evaluate block.
            if let Some(name) = block.params.get("into").and_then(|v| v.as_str()) {
                vars.set_from_outside(name, serde_json::to_string(&rows)?);
            }
            if let Some(name) = block.params.get("countInto").and_then(|v| v.as_str()) {
                vars.set(name, rows.len().to_string());
            }
            if let Some(name) = block.params.get("firstInto").and_then(|v| v.as_str()) {
                let column = block
                    .params
                    .get("firstColumn")
                    .and_then(|v| v.as_str())
                    .context(errcode::code("runner.firstIntoNeedsColumn"))?;
                let value = rows
                    .first()
                    .and_then(|row| row.get(column))
                    .map(|v| match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                vars.set_from_outside(name, value);
            }

            let least = block
                .params
                .get("minRows")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            if rows.len() < least {
                return Err(anyhow!(crate::errcode::code_with(
                    "runner.tooFewRows",
                    &[
                        ("rows", &rows.len().to_string()),
                        ("least", &least.to_string())
                    ]
                )));
            }
            Ok(())
        }

        "evaluate" => {
            let raw = block
                .params
                .get("script")
                .and_then(|v| v.as_str())
                .context(errcode::code_with(
                    "runner.blockNeedsField",
                    &[("kind", "evaluate"), ("field", "script")],
                ))?;

            // Interpolating outside text into a script means the page, the
            // server or the database gets to decide what code runs. Refuse it
            // and point at the alternative rather than silently mangling the
            // value, which would leave the project broken in a way nobody can
            // see.
            let borrowed = vars.outside_names_in(raw);
            if !borrowed.is_empty() {
                return Err(anyhow!(
                    "this script would run the value of {}, which came from \
                     outside the project — pass it through \"with\" instead, \
                     where it arrives as data",
                    borrowed
                        .iter()
                        .map(|n| format!("{n:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            // The safe path: named values are handed to the page as arguments,
            // so text stays text however many quotes it contains.
            let script = vars.expand(raw);
            let v = match bound_arguments(block, vars)? {
                Some(args) => evaluate_with(profile_id, &script, args).await?,
                None => evaluate(profile_id, &script).await?,
            };
            if let Some(name) = block.params.get("into").and_then(|x| x.as_str()) {
                vars.set_from_outside(name, value_to_text(&v));
            }
            Ok(())
        }

        other => Err(anyhow!(
            "{}",
            errcode::code_with("runner.unknownBlock", &[("kind", &format!("{other:?}"))])
        )),
    }
}

/// Open a page in the current tab and wait for its load.
async fn navigate(profile_id: &str, url: &str) -> Result<()> {
    // Subscribe before navigating, or a fast page can load before we
    // are listening and the step waits out its whole timeout.
    let watch = cdp::watch(profile_id).context(errcode::code("runner.profileGone"))?;
    cdp::page_call(profile_id, "Page.navigate", json!({ "url": url }))
        .await
        .with_context(|| format!("navigate to {url}"))?;
    if !watch.until("Page.loadEventFired", STEP_TIMEOUT).await {
        return Err(anyhow!(
            "{}",
            errcode::code_with("runner.navigateTimeout", &[("url", url)])
        ));
    }
    Ok(())
}

/// A text parameter the operator may leave out. An empty box is left out.
fn optional_text(block: &Block, name: &str, vars: &Variables) -> Option<String> {
    let raw = block.params.get(name)?.as_str()?;
    Some(vars.expand(raw)).filter(|text| !text.is_empty())
}

/// The tab that matches every part given. Another tab wins over the current
/// one: a step that switches tabs is asking to leave it.
fn pick_tab<'a>(
    tabs: &'a [cdp::Tab],
    current: Option<&str>,
    url: Option<&str>,
    title: Option<&str>,
) -> Option<&'a cdp::Tab> {
    let fits = |t: &&cdp::Tab| {
        url.is_none_or(|part| t.url.contains(part))
            && title.is_none_or(|part| t.title.contains(part))
    };
    tabs.iter()
        .filter(fits)
        .find(|t| Some(t.id.as_str()) != current)
        .or_else(|| tabs.iter().find(fits))
}

/// Move the run to another tab, remembering the one it leaves.
async fn go_to_tab(profile_id: &str, tab: &str, state: &mut RunState) -> Result<()> {
    if let Some(left) = cdp::current_tab(profile_id).filter(|id| id != tab) {
        state.left_tabs.retain(|id| *id != left);
        state.left_tabs.push(left);
    }
    use_tab(profile_id, tab, state).await
}

async fn use_tab(profile_id: &str, tab: &str, state: &mut RunState) -> Result<()> {
    cdp::use_tab(profile_id, tab).await?;
    state.known_tabs.insert(tab.to_string());
    // A recording follows the run into the tab.
    if state.traffic.is_some() {
        cdp::page_call(profile_id, "Network.enable", json!({})).await?;
    }
    Ok(())
}

fn read_text_expr(selector: &str) -> String {
    format!(
        "(() => {{ const el = document.querySelector({}); \
         return el ? (el.innerText ?? el.textContent ?? '') : null; }})()",
        js_string(selector)
    )
}

/// Poll for a selector until it matches or the step's time runs out.
async fn wait_for_selector(profile_id: &str, selector: &str) -> Result<()> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let expr = format!("document.querySelector({}) !== null", js_string(selector));
    loop {
        if let Ok(v) = evaluate(profile_id, &expr).await {
            if v.as_bool() == Some(true) {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "{}",
                errcode::code_with(
                    "runner.waitNoMatch",
                    &[
                        ("seconds", &STEP_TIMEOUT.as_secs().to_string()),
                        ("selector", selector),
                    ]
                )
            ));
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

/// Choose an option in a `<select>` by value.
///
/// The value is set the way `type` sets an input -- the native setter plus the
/// `input`/`change` events a framework listens for -- so a `<select>` bound to
/// React or Vue registers the choice. A dependent dropdown (a province list an
/// XHR fills in after the country is picked) has the `<select>` on the page
/// before its options arrive, so a value that is not there yet is retried until
/// the step's deadline rather than failed at once, exactly as
/// `wait_for_selector` waits for an element.
///
/// shortcut: a `<select multiple>` is set to this one value only; selecting
/// several at once is not modelled. Add a multi-value block if that is needed.
async fn select_option(profile_id: &str, selector: &str, value: &str) -> Result<()> {
    wait_for_selector(profile_id, selector).await?;
    let expr = format!(
        "(() => {{ const el = document.querySelector({}); \
         if (!el) return 'missing'; \
         if (el.tagName !== 'SELECT') return 'notselect'; \
         const val = {}; \
         if (!Array.from(el.options || []).some(o => o.value === val)) return 'nooption'; \
         const d = Object.getOwnPropertyDescriptor(el.constructor.prototype,'value'); \
         if (d && d.set) d.set.call(el, val); else el.value = val; \
         el.dispatchEvent(new Event('input', {{bubbles:true}})); \
         el.dispatchEvent(new Event('change', {{bubbles:true}})); \
         return 'ok'; }})()",
        js_string(selector),
        js_string(value)
    );
    let deadline = Instant::now() + STEP_TIMEOUT;
    loop {
        match evaluate(profile_id, &expr).await?.as_str() {
            Some("ok") => return Ok(()),
            // A `<datalist>` or a plain `<div>` matched the selector: the step
            // cannot select on it, and saying "no option" would send the
            // operator hunting for a value that was never the problem.
            Some("notselect") => {
                return Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.selectNotASelect", &[("selector", selector)])
                ))
            }
            Some("missing") => {
                return Err(anyhow!(
                    "{}",
                    errcode::code_with("runner.selectNoMatch", &[("selector", selector)])
                ))
            }
            // The option is not there yet: a dependent list may still be
            // loading, so keep polling until the deadline before giving up.
            Some("nooption") if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            _ => {
                return Err(anyhow!(
                    "{}",
                    errcode::code_with(
                        "runner.selectNoOption",
                        &[("selector", selector), ("value", value)]
                    )
                ))
            }
        }
    }
}

/// Evaluate an expression in the page and return its value.
/// The `with` parameter of an `evaluate` block: names to hand the page as
/// arguments.
///
/// Accepts `["a", "b"]` or `{"page_name": "var_name"}`. `None` means the block
/// had no `with`, which keeps the plain expression path for the vast majority
/// of scripts that need no data at all.
fn bound_arguments(block: &Block, vars: &Variables) -> Result<Option<Vec<(String, String)>>> {
    let Some(raw) = block.params.get("with") else {
        return Ok(None);
    };

    // Hand-written in the editor, so it arrives as a JSON string there and as
    // a real array or object over the API.
    let parsed;
    let raw = match raw {
        Value::String(s) if !s.trim().is_empty() => {
            parsed =
                serde_json::from_str::<Value>(s).context(errcode::code("runner.withNotJson"))?;
            &parsed
        }
        other => other,
    };

    let pairs: Vec<(String, String)> = match raw {
        Value::Array(items) => items
            .iter()
            .map(|item| {
                let name = item
                    .as_str()
                    .context(errcode::code("runner.withEntryNotName"))?;
                Ok((name.to_string(), name.to_string()))
            })
            .collect::<Result<_>>()?,
        Value::Object(map) => map
            .iter()
            .map(|(as_name, var)| {
                let var = var
                    .as_str()
                    .context(errcode::code("runner.withValueNotName"))?;
                Ok((as_name.clone(), var.to_string()))
            })
            .collect::<Result<_>>()?,
        Value::Null => return Ok(None),
        _ => return Err(anyhow!("{}", errcode::code("runner.withWrongShape"))),
    };

    if pairs.is_empty() {
        return Ok(None);
    }

    pairs
        .iter()
        .map(|(as_name, var)| {
            let value = vars.get(var).with_context(|| {
                errcode::code_with("runner.withUnknownVar", &[("var", &format!("{var:?}"))])
            })?;
            Ok((as_name.clone(), value.to_string()))
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

/// Run a script with values delivered as arguments rather than spliced in.
///
/// The script becomes the body of a function and the values are passed by
/// CDP as real arguments, so a value containing quotes, newlines or `</script>`
/// is data on arrival. This is the mechanism that makes refusing interpolation
/// reasonable: there is somewhere else for the value to go.
async fn evaluate_with(profile_id: &str, body: &str, args: Vec<(String, String)>) -> Result<Value> {
    let names: Vec<&str> = args.iter().map(|(n, _)| n.as_str()).collect();
    for name in &names {
        if !is_js_identifier(name) {
            return Err(anyhow!(
                "{name:?} cannot be the name of an argument; use letters, \
                 digits, _ or $, not starting with a digit"
            ));
        }
    }

    let declaration = format!("(function({}) {{ {body} }})", names.join(", "));
    let call_args: Vec<Value> = args
        .into_iter()
        .map(|(_, v)| json!({ "value": v }))
        .collect();

    // Evaluate the function, then call it with the values: Runtime.callFunctionOn
    // carries arguments across the boundary as data.
    let fun = cdp::page_call(
        profile_id,
        "Runtime.evaluate",
        json!({ "expression": declaration, "returnByValue": false }),
    )
    .await?;
    throw_if_page_threw(&fun)?;

    let object_id = fun
        .get("result")
        .and_then(|r| r.get("objectId"))
        .and_then(|id| id.as_str())
        .context(errcode::code("runner.scriptNotCallable"))?;

    let reply = cdp::page_call(
        profile_id,
        "Runtime.callFunctionOn",
        json!({
            "functionDeclaration": "function(...a) { return this(...a); }",
            "objectId": object_id,
            "arguments": call_args,
            "returnByValue": true,
            "awaitPromise": true,
        }),
    )
    .await?;
    throw_if_page_threw(&reply)?;

    Ok(reply
        .get("result")
        .and_then(|r| r.get("value"))
        .cloned()
        .unwrap_or(Value::Null))
}

fn is_js_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// A thrown exception comes back as a *successful* CDP reply carrying
/// `exceptionDetails`. Treating that as success is how a broken step passes.
fn throw_if_page_threw(reply: &Value) -> Result<()> {
    let Some(details) = reply.get("exceptionDetails") else {
        return Ok(());
    };
    let text = details
        .get("exception")
        .and_then(|e| e.get("description"))
        .and_then(|d| d.as_str())
        .or_else(|| details.get("text").and_then(|t| t.as_str()))
        .unwrap_or("the page threw while running this step");
    Err(anyhow!(text.to_string()))
}

async fn evaluate(profile_id: &str, expression: &str) -> Result<Value> {
    evaluate_as(false, profile_id, expression).await
}

async fn evaluate_as(user_gesture: bool, profile_id: &str, expression: &str) -> Result<Value> {
    let reply = cdp::page_call(
        profile_id,
        "Runtime.evaluate",
        json!({
            "expression": expression,
            "returnByValue": true,
            "awaitPromise": true,
            "userGesture": user_gesture,
        }),
    )
    .await?;

    throw_if_page_threw(&reply)?;

    Ok(reply
        .get("result")
        .and_then(|r| r.get("value"))
        .cloned()
        .unwrap_or(Value::Null))
}

/// The CDP fields `Input.dispatchKeyEvent` needs for a named key: its DOM
/// `key`, its physical `code`, the Windows virtual key-code handlers read, and
/// the `text` the key inserts, if any.
///
/// Only the keys an automation commonly presses are here -- Enter to submit,
/// Tab to move on, Escape to dismiss, the arrows and the navigation block. A
/// name outside the list is refused rather than sent as an event the page
/// quietly ignores. Matching is case-insensitive with a few everyday aliases.
///
/// `text` is what sets Enter and Space apart from the rest: a key that produces
/// a character has to carry it, or Chromium emits no `keypress` and the page
/// never sees the submit or the typed space. See `key_events`.
fn named_key(name: &str) -> Option<(&'static str, &'static str, i64, Option<&'static str>)> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "enter" | "return" => ("Enter", "Enter", 13, Some("\r")),
        "tab" => ("Tab", "Tab", 9, None),
        "escape" | "esc" => ("Escape", "Escape", 27, None),
        "backspace" => ("Backspace", "Backspace", 8, None),
        "delete" | "del" => ("Delete", "Delete", 46, None),
        "arrowup" | "up" => ("ArrowUp", "ArrowUp", 38, None),
        "arrowdown" | "down" => ("ArrowDown", "ArrowDown", 40, None),
        "arrowleft" | "left" => ("ArrowLeft", "ArrowLeft", 37, None),
        "arrowright" | "right" => ("ArrowRight", "ArrowRight", 39, None),
        "home" => ("Home", "Home", 36, None),
        "end" => ("End", "End", 35, None),
        "pageup" => ("PageUp", "PageUp", 33, None),
        "pagedown" => ("PageDown", "PageDown", 34, None),
        "space" => (" ", "Space", 32, Some(" ")),
        _ => return None,
    })
}

/// The pair of `Input.dispatchKeyEvent` payloads that press and release a key.
///
/// Puppeteer's rule, and the reason keyDown alone was not enough: a key that
/// produces text dispatches `keyDown` carrying that `text`, so Chromium raises
/// the `keypress`/`input` that makes Enter submit a form and Space type a
/// space; a key with no text dispatches `rawKeyDown`, which moves focus or
/// scrolls without inserting a stray character. The release is always a plain
/// `keyUp` with no text. An unknown name yields no events.
fn key_events(name: &str) -> Option<Vec<Value>> {
    let (key, code, vk, text) = named_key(name)?;
    let mut down = json!({
        "type": if text.is_some() { "keyDown" } else { "rawKeyDown" },
        "key": key,
        "code": code,
        "windowsVirtualKeyCode": vk,
        "nativeVirtualKeyCode": vk,
    });
    if let Some(text) = text {
        down["text"] = json!(text);
    }
    let up = json!({
        "type": "keyUp",
        "key": key,
        "code": code,
        "windowsVirtualKeyCode": vk,
        "nativeVirtualKeyCode": vk,
    });
    Some(vec![down, up])
}

/// A JS string literal that cannot break out of its quotes, whatever the
/// operator typed into the selector box.
fn js_string(s: &str) -> String {
    Value::String(s.to_string()).to_string()
}

fn value_to_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Run a saved project by id against a running profile, attaching if needed.
///
/// Shared by the HTTP API and the desktop UI so both enforce the same rules:
/// the profile must already be running (a run never launches a browser as a
/// side effect), and it must expose a debugging port the launcher itself
/// recorded, so a run cannot reach a browser the launcher does not own.
pub async fn run_saved(
    project_id: &str,
    profile_id: &str,
    seed: HashMap<String, String>,
) -> Result<RunReport> {
    let project = crate::automation::get(project_id)?;
    run_guarded(&project, profile_id, seed).await
}

/// Run a saved project for the operator at the launcher, opening the profile
/// with a debugging port if it is closed. It stays open for them to look at,
/// unless `close_after`: a run over many profiles would leave them all open.
pub async fn run_opening(
    project_id: &str,
    profile_id: &str,
    seed: HashMap<String, String>,
    close_after: bool,
) -> Result<RunReport> {
    let project = crate::automation::get(project_id)?;
    let _turn = take_turn(profile_id)?;
    let opened = if drives_a_page(&project) {
        open_if_closed(profile_id).await?
    } else {
        None
    };
    let report = run_checked(&project, profile_id, seed).await;
    if close_after {
        return after_closing(report, close_opened(profile_id, opened).await);
    }
    report
}

/// Run a saved project because its time came: waits for its turn in the
/// profile, and closes the browser it opened. None when the project was
/// deleted, or its schedule changed, while it waited.
pub async fn run_scheduled(project_id: &str, profile_id: &str) -> Result<Option<RunReport>> {
    let _turn = turns(profile_id).lock_owned().await;
    let Some(project) = crate::automation::list()?.into_iter().find(|p| {
        let schedule = p.run.schedule.as_ref();
        p.id == project_id && schedule.is_some_and(|s| s.enabled && s.profile_id == profile_id)
    }) else {
        return Ok(None);
    };
    let opened = if drives_a_page(&project) {
        open_if_closed(profile_id).await?
    } else {
        None
    };
    let report = run_checked(&project, profile_id, HashMap::new()).await;
    after_closing(report, close_opened(profile_id, opened).await).map(Some)
}

/// What the run did stands, however closing its browser went: a passed run told
/// as failed would be repeated.
fn after_closing(report: Result<RunReport>, closed: Result<()>) -> Result<RunReport> {
    if let Err(e) = closed {
        eprintln!("[launcher] a browser opened for a run was not closed: {e:#}");
    }
    report
}

/// Close the browser a run opened, and only that one: the operator may have
/// closed it and opened their own since.
async fn close_opened(
    profile_id: &str,
    opened: Option<crate::launch::LaunchOutcome>,
) -> Result<()> {
    if let Some(browser) = opened {
        crate::process::Tracker::shared()
            .kill_if_instance(profile_id, browser.pid, &browser.launch_instance_token)
            .await?;
        wait_until_closed(profile_id, CLOSING_LIMIT).await;
        if crate::process::Tracker::shared().is_closing(profile_id) {
            eprintln!("[launcher] a browser opened for a run is still closing: {profile_id}");
        }
    }
    Ok(())
}

/// Longer than any stop: one that has to look the browser up through WMI takes
/// over a minute on a busy computer.
const CLOSING_LIMIT: Duration = Duration::from_secs(120);

/// Stopping a browser only asks it to close. The turn is kept until it has, or
/// the next run would start in a browser that is going away. One that the
/// operator opened in its place is not closing, so nothing waits for that.
pub(crate) async fn wait_until_closed(profile_id: &str, limit: Duration) {
    let deadline = Instant::now() + limit;
    while crate::process::Tracker::shared().is_closing(profile_id) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn open_if_closed(profile_id: &str) -> Result<Option<crate::launch::LaunchOutcome>> {
    // One the operator has just stopped is no browser to run in.
    wait_until_closed(profile_id, CLOSING_LIMIT).await;
    if crate::is_profile_running(profile_id) {
        return Ok(None);
    }
    if crate::migrate::in_progress() {
        return Err(anyhow!(errcode::code("profile.beingMovedRetry")));
    }
    crate::launch::launch_profile(profile_id, true, false, false)
        .await
        .map(Some)
}

/// One run at a time per profile: two would click and type in the same tab, or
/// share the profile's one HTTP session.
fn turns(profile_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static T: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    T.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .entry(profile_id.to_string())
        .or_default()
        .clone()
}

fn take_turn(profile_id: &str) -> Result<tokio::sync::OwnedMutexGuard<()>> {
    try_turn(profile_id)
        .ok_or_else(|| refuse(RunRefusal::Busy, errcode::code("runner.profileBusy")))
}

/// The turn in a profile, None while a run has it.
pub(crate) fn try_turn(profile_id: &str) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    turns(profile_id).try_lock_owned().ok()
}

/// Run a project that was handed to us rather than saved.
///
/// Callers that build a project on the fly -- the MCP traffic tool asking
/// "what did this page request?" -- go through here so they are held to the
/// same rules as a saved run instead of reaching the runner unguarded.
pub async fn run_unsaved(
    project: &Project,
    profile_id: &str,
    seed: HashMap<String, String>,
) -> Result<RunReport> {
    run_guarded(project, profile_id, seed).await
}

/// Why a run was refused before it started.
///
/// The HTTP API has to answer 409 rather than 500 when a profile is simply not
/// ready, and it used to decide that by searching the message for "is not
/// running". Once the message became an error code for translation there was
/// no English left to search, so the reason is carried as a type instead —
/// the same shape `profile.rs` already uses. A caller asks what went wrong
/// rather than reading the prose written for a human.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunRefusal {
    /// The profile is not running at all.
    ProfileNotRunning,
    /// It is running, but without a debugging port to attach to.
    NoDebuggingPort,
    /// Another run is using it.
    Busy,
}

#[derive(Debug)]
pub struct RunRefusedError {
    kind: RunRefusal,
    message: String,
}

impl std::fmt::Display for RunRefusedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunRefusedError {}

fn refuse(kind: RunRefusal, message: impl Into<String>) -> anyhow::Error {
    RunRefusedError {
        kind,
        message: message.into(),
    }
    .into()
}

/// The reason a run was refused, if it was refused rather than failing.
pub fn run_refusal(error: &anyhow::Error) -> Option<RunRefusal> {
    error
        .downcast_ref::<RunRefusedError>()
        .map(|error| error.kind)
}

async fn run_guarded(
    project: &Project,
    profile_id: &str,
    seed: HashMap<String, String>,
) -> Result<RunReport> {
    let _turn = take_turn(profile_id)?;
    run_checked(project, profile_id, seed).await
}

/// The guards every run passes, whoever asked for it.
async fn run_checked(
    project: &Project,
    profile_id: &str,
    seed: HashMap<String, String>,
) -> Result<RunReport> {
    // A project with no page blocks needs no browser, so requiring one would
    // refuse runs that are pure HTTP and file work.
    if drives_a_page(project) {
        if !crate::is_profile_running(profile_id) {
            return Err(refuse(
                RunRefusal::ProfileNotRunning,
                errcode::code_with("runner.profileNotRunning", &[("profile_id", profile_id)]),
            ));
        }

        if !cdp::is_attached(profile_id) {
            let endpoint = crate::process::Tracker::shared()
                .cdp(profile_id)
                .ok_or_else(|| {
                    refuse(
                        RunRefusal::NoDebuggingPort,
                        errcode::code_with("runner.noDebuggingPort", &[("profile_id", profile_id)]),
                    )
                })?;
            cdp::attach(profile_id.to_string(), endpoint.web_socket_debugger_url).await?;
        } else if cdp::current_tab(profile_id).is_none() {
            // The tab the last run ended on has been closed since.
            let tabs = cdp::tabs(profile_id).await?;
            let tab = tabs.first().context(errcode::code("cdp.noPageToDrive"))?;
            cdp::use_tab(profile_id, &tab.id).await?;
        }
    }

    run(project, profile_id, seed).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automation::{Block, Branch, Project, RunSettings};

    fn vars(pairs: &[(&str, &str)]) -> Variables {
        Variables::new(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    fn block(id: &str, kind: &str, params: Value) -> Block {
        Block {
            id: id.into(),
            kind: kind.into(),
            label: String::new(),
            params,
            enabled: true,
            x: 0.0,
            y: 0.0,
            on_done: Branch::Next,
            secrets: Vec::new(),
            on_fail: Branch::Stop,
        }
    }

    #[test]
    fn a_profile_takes_one_run_at_a_time() {
        let first = take_turn("busy-profile").expect("nothing runs yet");
        let refused = take_turn("busy-profile").expect_err("one is running");
        assert_eq!(run_refusal(&refused), Some(RunRefusal::Busy));
        assert!(take_turn("another-profile").is_ok());
        drop(first);
        assert!(take_turn("busy-profile").is_ok());
    }

    #[tokio::test]
    async fn the_next_run_waits_for_a_closing_browser_and_no_other() {
        let _shared = crate::process::SHARED_TRACKER_TEST_LOCK.lock().await;
        let tracker = crate::process::Tracker::shared();
        let id = "closing-profile";
        let _stop = tracker.set_running_instance_for_test(id, 7, "opened-for-a-run");
        tracker
            .kill_if_instance(id, 7, "opened-for-a-run")
            .await
            .unwrap();
        // It ends after a while, and the operator opens the profile at once.
        let reopened = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            tracker.set_running_for_test(id, true);
        });
        let started = Instant::now();
        let opened = tokio::time::timeout(Duration::from_secs(20), open_if_closed(id))
            .await
            .expect("waits for the closing browser only");
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(opened.unwrap().is_none(), "theirs is used as it is");

        // A stop meant for the browser that has gone leaves theirs alone.
        tracker
            .kill_if_instance(id, 7, "opened-for-a-run")
            .await
            .unwrap();
        assert!(!tracker.is_closing(id));
        reopened.await.unwrap();
        tracker.set_running_for_test(id, false);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_scheduled_run_that_waited_uses_the_project_as_it_is_now() {
        let _root = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        let save = |id: &str, enabled: bool, value: &str| {
            crate::automation::save(
                serde_json::from_value(json!({
                    "id": id, "name": "n", "created_at": 0, "updated_at": 0,
                    "blocks": [{ "id": "v", "kind": "setVariable",
                        "params": { "name": "who", "value": value } }],
                    "run": { "schedule": { "enabled": enabled, "profile_id": "queued-profile",
                        "at": "09:00" } },
                }))
                .unwrap(),
            )
            .unwrap()
            .id
        };
        let (edited, off) = (save("edited", true, "old"), save("off", true, "old"));

        let busy = take_turn("queued-profile").unwrap();
        let both = tokio::spawn({
            let (edited, off) = (edited.clone(), off.clone());
            async move {
                tokio::join!(
                    run_scheduled(&edited, "queued-profile"),
                    run_scheduled(&off, "queued-profile")
                )
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        save(&edited, true, "new");
        save(&off, false, "old");
        drop(busy);
        let (ran, skipped) = both.await.unwrap();
        crate::store::set_config_root(None);

        assert_eq!(ran.unwrap().unwrap().variables["who"], "new");
        assert!(skipped.unwrap().is_none(), "its schedule was switched off");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "starts the installed engine"]
    #[allow(clippy::await_holding_lock)]
    async fn two_projects_due_together_each_get_the_closed_profile() {
        let _root = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        let page = dir.path().join("page.html");
        std::fs::write(&page, "<title>Due</title><h1 id=t>ready</h1>").unwrap();
        let url = format!("file:///{}", page.display().to_string().replace('\\', "/"));
        std::fs::write(
            dir.path().join("settings.json"),
            r#"{"extra_args":"--window-position=-32000,-32000"}"#,
        )
        .unwrap();
        let mut profile: crate::profile::StoredProfile = serde_json::from_value(json!({
            "_meta": { "id": "due-profile", "name": "Due" }
        }))
        .unwrap();
        crate::profile::save_raw(&mut profile).unwrap();
        let id = profile.meta.id.clone();
        for project in ["first", "second"] {
            crate::automation::save(
                serde_json::from_value(json!({
                    "id": project, "name": project, "created_at": 0, "updated_at": 0,
                    "blocks": [
                        { "id": "go", "kind": "navigate", "params": { "url": url } },
                        { "id": "read", "kind": "readText",
                          "params": { "selector": "#t", "into": "seen" } },
                    ],
                    "run": { "schedule": { "enabled": true, "profile_id": id, "at": "09:00" } },
                }))
                .unwrap(),
            )
            .unwrap();
        }

        let (first, second) =
            tokio::join!(run_scheduled("first", &id), run_scheduled("second", &id));
        let left_open = crate::is_profile_running(&id);
        crate::store::set_config_root(None);

        let both = format!("{first:?}\n{second:?}");
        for report in [first, second] {
            let report = report.expect(&both).expect(&both);
            assert!(report.ok, "{report:?}");
            assert_eq!(report.variables["seen"], "ready");
        }
        assert!(
            !left_open,
            "a browser opened for a schedule is closed after"
        );
    }

    #[test]
    fn switching_tabs_prefers_another_tab_over_the_current_one() {
        let tab = |id: &str, url: &str, title: &str| cdp::Tab {
            id: id.into(),
            url: url.into(),
            title: title.into(),
        };
        let tabs = [
            tab("a", "https://shop.test/1", "Shop"),
            tab("b", "https://mail.test/", "Inbox"),
            tab("c", "https://shop.test/2", "Cart"),
        ];
        let pick = |current, url, title| pick_tab(&tabs, current, url, title).map(|t| &t.id[..]);
        assert_eq!(pick(Some("a"), Some("shop.test"), None), Some("c"));
        assert_eq!(pick(Some("b"), Some("mail.test"), None), Some("b"));
        assert_eq!(pick(None, Some("shop.test"), Some("Cart")), Some("c"));
        assert_eq!(pick(Some("a"), Some("mail.test"), Some("Cart")), None);
    }

    /// Run one block with no recorder started, the way a project that forgot
    /// its `recordTraffic` block would.
    async fn perform_alone(b: &Block) -> Result<()> {
        let mut v = vars(&[]);
        let mut state = RunState::default();
        perform(b, "no-such-profile", &mut v, &mut state).await
    }

    #[tokio::test]
    async fn asserting_on_traffic_nobody_recorded_says_so() {
        // The failure an operator actually hits: they added assertRequest and
        // not the record block that has to come before it. Reporting "no
        // request matched" there would send them looking at the page.
        let b = block("b1", "assertRequest", json!({ "urlContains": "/login" }));
        let e = perform_alone(&b).await.unwrap_err();
        let msg = format!("{e:#}");
        // The message is an error code now; the sentence it stands for still
        // names recordTraffic, which is the part worth asserting.
        assert!(
            msg.contains("runner.notRecording"),
            "the error should name the block that is missing, got: {msg}"
        );
    }

    #[test]
    fn a_refusal_is_recognised_without_reading_its_words() {
        // This is the property the HTTP API depends on for its 409. It used to
        // hold only because the message happened to contain "is not running",
        // which stopped being true the moment the message became translatable.
        let refusal = refuse(
            RunRefusal::ProfileNotRunning,
            errcode::code_with("runner.profileNotRunning", &[("profile_id", "p1")]),
        );
        assert_eq!(run_refusal(&refusal), Some(RunRefusal::ProfileNotRunning));

        // It survives being wrapped, because anyhow context is how the run
        // path reports where a failure happened.
        let wrapped = refusal.context("while starting the run");
        assert_eq!(run_refusal(&wrapped), Some(RunRefusal::ProfileNotRunning));

        // And an ordinary failure is not mistaken for a refusal.
        let ordinary = anyhow!("the page crashed");
        assert_eq!(run_refusal(&ordinary), None);
    }

    #[tokio::test]
    async fn a_wait_takes_its_delay_from_a_variable() {
        let mut v = vars(&[("delay", "20")]);
        let mut state = RunState::default();
        let b = block("b1", "wait", json!({ "ms": "{{delay}}" }));
        perform(&b, "no-such-profile", &mut v, &mut state)
            .await
            .expect("a variable holding a number is a delay");

        let mut v = vars(&[("delay", "soon")]);
        let e = perform(&b, "no-such-profile", &mut v, &mut state)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("runner.blockNeedsField"));
    }

    #[tokio::test]
    async fn stopping_a_recording_that_never_started_says_so() {
        let b = block("b1", "stopTraffic", json!({}));
        let e = perform_alone(&b).await.unwrap_err();
        assert!(format!("{e:#}").contains("runner.notRecording"));
    }

    #[tokio::test]
    async fn recording_traffic_on_a_dead_profile_fails_rather_than_hangs() {
        // Same contract as every other block: a profile that went away is a
        // failed step, not a run that never finishes.
        let b = block("b1", "recordTraffic", json!({}));
        assert!(perform_alone(&b).await.is_err());
    }

    #[test]
    fn the_traffic_blocks_are_ones_this_build_will_run() {
        // A block the editor offers but `run` refuses is a project that saves
        // and then cannot start at all.
        let p = project(vec![
            block("b1", "recordTraffic", json!({})),
            block("b2", "assertRequest", json!({ "urlContains": "/x" })),
            block("b3", "stopTraffic", json!({})),
        ]);
        assert!(unsupported_blocks(&p).is_empty());
    }

    fn project(blocks: Vec<Block>) -> Project {
        Project {
            id: "p1".into(),
            name: "Test".into(),
            notes: String::new(),
            blocks,
            run: RunSettings::default(),
            created_at: 0,
            updated_at: 0,
        }
    }

    /// A code goes into a field and nowhere a report or a page can read it back.
    #[test]
    fn only_a_type_step_gets_the_two_factor_code() {
        let _lock = crate::store::config_root_test_lock().lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(temp.path().join("config")));
        crate::store::set_data_root(Some(temp.path().join("data")));
        let id = "two-factor-run";
        std::fs::write(crate::profile::path_for(id).unwrap(), "{}").unwrap();
        let mut vars = Variables::default();
        vars.set_from_outside("page", "{{2fa_code}}");
        let typed = |text: &str| {
            let step = block("t", "type", json!({ "selector": "#code", "text": text }));
            text_with_code(&step, id, &vars)
        };
        let without = typed("{{ 2fa_code }}");
        crate::two_factor::set(id, "JBSWY3DPEHPK3PXP").unwrap();
        let with = typed("code {{ 2fa_code }}").unwrap().unwrap();
        let from_page = typed("{{page}}").unwrap();
        let set = block(
            "v",
            "setVariable",
            json!({ "name": "copy", "value": "{{2fa_code}}" }),
        );
        let report = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run(&project(vec![set]), id, HashMap::new()))
            .unwrap();
        crate::store::set_data_root(None);
        crate::store::set_config_root(None);
        assert!(without.is_err());
        let code = with.strip_prefix("code ").unwrap();
        assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(from_page, None);
        assert_eq!(report.variables["copy"], "{{2fa_code}}");
    }

    #[test]
    fn what_a_page_throws_about_a_code_is_not_reported() {
        let thrown = || anyhow!("Error: got 287082");
        assert_eq!(
            typing_error(thrown(), false, "#a").to_string(),
            "Error: got 287082"
        );
        let told = typing_error(thrown(), true, "#a").to_string();
        assert!(!told.contains("287082") && told.contains("#a"), "{told}");
    }

    #[test]
    fn a_passed_run_stays_passed_when_its_browser_does_not_close() {
        let report = tokio::runtime::Runtime::new().unwrap().block_on(run(
            &project(vec![]),
            "p",
            HashMap::new(),
        ));
        assert!(after_closing(report, Err(anyhow!("stuck"))).unwrap().ok);
        assert!(after_closing(Err(anyhow!("no run")), Ok(())).is_err());
    }

    #[test]
    fn a_placeholder_becomes_its_value() {
        let v = vars(&[("user", "ann")]);
        assert_eq!(v.expand("hello {{user}}"), "hello ann");
        assert_eq!(v.expand("{{user}}{{user}}"), "annann");
        assert_eq!(v.expand("{{ user }}"), "ann");
    }

    #[test]
    fn an_unknown_placeholder_is_left_visible_rather_than_blanked() {
        // A literal {{token}} in a field is an obvious bug; an empty string
        // silently submits a form with a missing value.
        let v = vars(&[("user", "ann")]);
        assert_eq!(v.expand("{{missing}}"), "{{missing}}");
        assert_eq!(v.expand("{{user}}/{{missing}}"), "ann/{{missing}}");
    }

    #[test]
    fn text_with_no_placeholders_survives_untouched() {
        let v = vars(&[]);
        assert_eq!(v.expand("plain"), "plain");
        assert_eq!(v.expand("a { b } c"), "a { b } c");
        assert_eq!(v.expand("{{unclosed"), "{{unclosed");
        assert_eq!(v.expand("{{user\n}}"), "{{user\n}}");
    }

    #[test]
    fn a_selector_cannot_break_out_of_its_javascript_string() {
        // An operator pasting a selector containing a quote must not end up
        // executing whatever follows it.
        let hostile = r#"a"]); alert(1); //"#;
        let literal = js_string(hostile);
        assert!(literal.starts_with('"') && literal.ends_with('"'));

        // Every quote inside the literal must be escaped, or the rest of the
        // selector becomes code.
        let inner: Vec<char> = literal[1..literal.len() - 1].chars().collect();
        for (i, c) in inner.iter().enumerate() {
            if *c == '"' {
                let escaped = i > 0 && inner[i - 1] == '\\';
                assert!(escaped, "an unescaped quote survived: {literal}");
            }
        }

        let parsed: String = serde_json::from_str(&literal).expect("a valid JS/JSON string");
        assert_eq!(parsed, hostile, "escaping must not change the selector");
    }

    #[test]
    fn an_unknown_block_is_named_before_the_run_starts() {
        let p = project(vec![
            block("a", "navigate", json!({ "url": "https://example.com" })),
            block("b", "wasm", json!({})),
        ]);
        let unknown = unsupported_blocks(&p);
        assert_eq!(unknown, vec![("b".to_string(), "wasm".to_string())]);
    }

    #[test]
    fn a_disabled_unknown_block_does_not_block_the_run() {
        let mut p = project(vec![block("b", "wasm", json!({}))]);
        p.blocks[0].enabled = false;
        assert!(unsupported_blocks(&p).is_empty());
    }

    #[test]
    fn a_pass_starts_where_the_project_says() {
        let mut p = project(vec![
            block("a", "wait", json!({ "ms": 1 })),
            block("b", "wait", json!({ "ms": 1 })),
        ]);
        assert_eq!(start_index(&p), Some(0));
        p.run.start = "b".into();
        assert_eq!(start_index(&p), Some(1));
    }

    #[test]
    fn a_start_block_that_was_deleted_falls_back_to_the_top() {
        // Running nothing at all and calling it a success is worse than
        // running the script from its first step.
        let mut p = project(vec![block("a", "wait", json!({ "ms": 1 }))]);
        p.run.start = "gone".into();
        assert_eq!(start_index(&p), Some(0));
    }

    #[test]
    fn an_empty_project_has_nowhere_to_start() {
        assert_eq!(start_index(&project(vec![])), None);
    }

    /// The flip side of the rule above: work that never touches a page should
    /// not have to start a browser to get done.
    #[tokio::test]
    async fn a_project_of_only_offline_blocks_needs_no_browser() {
        let p = project(vec![block("a", "wait", json!({ "ms": 1 }))]);
        let report = run(&p, "no-such-profile", HashMap::new())
            .await
            .expect("a project with no page blocks should run without one");
        assert!(report.ok, "the run should have succeeded: {report:?}");
    }

    #[test]
    fn instant_failures_pause_longer_each_time_up_to_eight() {
        assert_eq!(idle_pause(0), None);
        assert_eq!(idle_pause(19), None);
        assert_eq!(idle_pause(20), Some(PAUSE_UNIT));
        assert_eq!(idle_pause(21), None);
        assert_eq!(idle_pause(40), Some(PAUSE_UNIT * 2));
        assert_eq!(idle_pause(60), Some(PAUSE_UNIT * 4));
        assert_eq!(idle_pause(80), Some(PAUSE_UNIT * 8));
        assert_eq!(idle_pause(99), None);
        assert_eq!(idle_pause(200), Some(PAUSE_UNIT * 8));
    }

    #[test]
    fn instant_passes_pause_every_thousand_and_never_stop() {
        assert_eq!(instant_pass_pause(0), None);
        assert_eq!(instant_pass_pause(999), None);
        assert_eq!(instant_pass_pause(1000), Some(PAUSE_UNIT));
        assert_eq!(instant_pass_pause(1001), None);
        assert_eq!(instant_pass_pause(50_000), Some(PAUSE_UNIT));
    }

    #[test]
    fn only_a_slow_step_resets_the_pace() {
        let mut idle = 0;
        let quick = Duration::from_millis(1);
        for _ in 0..19 {
            assert_eq!(pace(&mut idle, true, quick), None);
            assert_eq!(pace(&mut idle, false, quick), None);
        }
        assert_eq!(pace(&mut idle, true, quick), Some(PAUSE_UNIT));
        assert_eq!(idle, 20);
        assert_eq!(pace(&mut idle, false, INSTANT_FAIL), None);
        assert_eq!(idle, 0);
        // A failure that took its time tried something: not a spin either.
        pace(&mut idle, true, quick);
        pace(&mut idle, true, INSTANT_FAIL);
        assert_eq!(idle, 0);
    }

    /// The spin this guards against: an hours-long project whose only step
    /// fails at once and moves on. Without the guard it runs flat out until
    /// the hours are up and keeps every failed step in memory.
    #[tokio::test]
    async fn an_hours_run_of_a_step_that_always_fails_at_once_stops() {
        let mut b = block("broken", "wait", json!({ "ms": "soon" }));
        b.on_fail = Branch::Next;
        let mut p = project(vec![b]);
        p.run.loops = 0;
        p.run.hours = 1.0;
        let report = tokio::time::timeout(
            Duration::from_secs(20),
            run(&p, "no-such-profile", HashMap::new()),
        )
        .await
        .expect("the run must stop by itself")
        .expect("a project of offline blocks runs");
        assert!(!report.ok);
        assert_eq!(report.steps.len(), FAIL_STREAK_STOP as usize);
        assert_eq!(report.passes, FAIL_STREAK_STOP);
        let why = report.stopped_because.expect("the run says why it stopped");
        assert!(
            why.contains("100 steps in a row failed at once") && why.contains("step broken"),
            "{why}"
        );
    }

    /// Polling with retries waits between tries, so it is neither paced nor
    /// stopped, however many tries it takes.
    #[tokio::test]
    async fn retries_of_a_fast_failing_step_do_not_stop_the_run() {
        let mut b = block("poll", "wait", json!({ "ms": "soon" }));
        b.on_fail = Branch::Retry(150);
        let report = run(&project(vec![b]), "no-such-profile", HashMap::new())
            .await
            .unwrap();
        assert_eq!(report.steps.len(), 151);
        assert_eq!(report.stopped_because, None);
        assert!(!report.ok, "the step never worked");
    }

    /// Quick steps that work are paced, never stopped, and the report keeps
    /// only the most recent steps.
    #[tokio::test]
    async fn a_long_run_of_quick_steps_keeps_only_the_latest_reports() {
        let mut p = project(vec![block(
            "v",
            "setVariable",
            json!({ "name": "n", "value": "x" }),
        )]);
        p.run.loops = 1500;
        let report = run(&p, "no-such-profile", HashMap::new()).await.unwrap();
        assert!(report.ok, "{:?}", report.stopped_because);
        assert_eq!(report.passes, 1500);
        assert_eq!(report.steps.len(), MAX_STEP_REPORTS);
        assert_eq!(report.steps_dropped, 500);
    }

    #[tokio::test]
    async fn a_run_against_an_unattached_profile_is_refused_not_reported_as_success() {
        // A page block, because those are the ones that need a browser: a
        // project of pure waits has nothing to attach to and is allowed to run.
        let p = project(vec![block(
            "a",
            "navigate",
            json!({ "url": "https://example.com" }),
        )]);
        let err = run(&p, "no-such-profile", HashMap::new())
            .await
            .expect_err("a run with no browser must fail");
        let english = crate::errcode::resolve_to_english(&err.to_string());
        assert!(
            english.contains("not attached"),
            "the error should say why: {english}"
        );
    }

    // `expand` trims a placeholder's name before looking it up, so `{{ from_page }}`
    // and `{{from_page}}` substitute the very same value. The provenance check has
    // to agree with it, or a single space is enough to walk an outside-chosen
    // string straight into a sink that executes it.
    #[test]
    fn a_space_inside_the_braces_does_not_hide_where_the_value_came_from() {
        let mut v = vars(&[]);
        v.set_from_outside("from_page", "1; DROP TABLE profiles");

        assert_eq!(v.expand("{{ from_page }}"), v.expand("{{from_page}}"));
        assert_eq!(
            v.outside_names_in("select {{ from_page }}"),
            vec!["from_page".to_string()],
            "a padded placeholder still interpolates outside text"
        );
    }

    #[test]
    fn a_padded_placeholder_is_refused_by_both_sinks() {
        let mut v = vars(&[]);
        v.set_from_outside("payload", "whatever the page said");

        refuse_outside_sql("select * from t where a = '{{ payload }}'", &v)
            .expect_err("sql built from outside text must be refused however it is spelled");

        let script = block("a", "evaluate", json!({ "script": "return {{ payload }}" }));
        let raw = script
            .params
            .get("script")
            .and_then(|x| x.as_str())
            .expect("the fixture has a script");
        assert!(
            !v.outside_names_in(raw).is_empty(),
            "an evaluate script must not lose provenance to a space"
        );
    }

    // Provenance has to survive being copied. Assigning an outside value to a new
    // name through `setVariable` must carry the mark with it, or the guard can be
    // undone by one extra step.
    #[test]
    fn copying_an_outside_value_into_another_name_keeps_it_outside() {
        let mut v = vars(&[]);
        v.set_from_outside("first", "from the page");

        let raw = "{{ first }}";
        let borrowed = v.outside_names_in(raw);
        assert!(!borrowed.is_empty(), "the source is outside-derived");

        // What the setVariable block does when it decides the value is safe.
        let expanded = v.expand(raw);
        if v.outside_names_in(raw).is_empty() {
            v.set("second", expanded);
        } else {
            v.set_from_outside("second", expanded);
        }

        assert_eq!(
            v.outside_names_in("select {{second}}"),
            vec!["second".to_string()],
            "the copy is as outside-derived as the original"
        );
    }

    #[test]
    fn a_missing_parameter_is_reported_by_name() {
        let b = block("a", "navigate", json!({}));
        let err = param_text(&b, "url", &vars(&[])).expect_err("a navigate with no url must fail");
        assert!(err.to_string().contains("url"), "got: {err}");
    }

    #[test]
    fn a_parameter_carries_variables_into_the_step() {
        let b = block("a", "navigate", json!({ "url": "https://{{host}}/in" }));
        let got = param_text(&b, "url", &vars(&[("host", "example.com")])).unwrap();
        assert_eq!(got, "https://example.com/in");
    }

    #[test]
    fn a_value_read_from_the_page_keeps_its_text_shape() {
        assert_eq!(value_to_text(&json!("plain")), "plain");
        assert_eq!(value_to_text(&json!(null)), "");
        assert_eq!(value_to_text(&json!(42)), "42");
        assert_eq!(value_to_text(&json!(true)), "true");
    }

    #[test]
    fn the_new_page_blocks_are_ones_this_build_will_run() {
        // The same contract as every other block: a kind the editor can build
        // must be one `run` will accept, or the project saves and cannot start.
        let p = project(vec![
            block("b1", "scrollIntoView", json!({ "selector": "#x" })),
            block(
                "b2",
                "selectOption",
                json!({ "selector": "#s", "value": "a" }),
            ),
            block("b3", "pressKey", json!({ "key": "Enter" })),
        ]);
        assert!(unsupported_blocks(&p).is_empty());
    }

    #[tokio::test]
    async fn scrolling_without_a_selector_says_which_field_is_missing() {
        let b = block("b1", "scrollIntoView", json!({}));
        let e = perform_alone(&b).await.unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("runner.blockNeedsField"), "got: {msg}");
        assert!(msg.contains("selector"), "got: {msg}");
    }

    #[tokio::test]
    async fn selecting_an_option_without_a_value_says_which_field_is_missing() {
        // The selector is present, so the failure must name the value box the
        // operator left empty rather than the selector they filled in.
        let b = block("b1", "selectOption", json!({ "selector": "#country" }));
        let e = perform_alone(&b).await.unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("runner.blockNeedsField"), "got: {msg}");
        assert!(msg.contains("value"), "got: {msg}");
    }

    #[tokio::test]
    async fn pressing_an_unknown_key_is_refused_before_the_page_is_touched() {
        // "F13" is not in the map, so the step fails with a clear error instead
        // of dispatching an event the page silently ignores -- and because the
        // check runs before any CDP call, it fails without a browser at all.
        let b = block("b1", "pressKey", json!({ "key": "F13" }));
        let e = perform_alone(&b).await.unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("runner.pressKeyUnknownKey"), "got: {msg}");
    }

    #[tokio::test]
    async fn pressing_a_blank_key_reports_a_missing_field_not_an_unknown_key() {
        // A box left empty is a field the operator forgot, so it must read as a
        // missing field rather than "  is not a key this build can press".
        let b = block("b1", "pressKey", json!({ "key": "   " }));
        let e = perform_alone(&b).await.unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("runner.blockNeedsField"), "got: {msg}");
        assert!(!msg.contains("runner.pressKeyUnknownKey"), "got: {msg}");
    }

    #[test]
    fn named_key_maps_the_common_keys_and_rejects_the_rest() {
        assert_eq!(named_key("Enter"), Some(("Enter", "Enter", 13, Some("\r"))));
        // Case and surrounding space do not matter, and aliases resolve.
        assert_eq!(
            named_key("  enter "),
            Some(("Enter", "Enter", 13, Some("\r")))
        );
        assert_eq!(named_key("esc"), Some(("Escape", "Escape", 27, None)));
        assert_eq!(
            named_key("down"),
            Some(("ArrowDown", "ArrowDown", 40, None))
        );
        assert_eq!(named_key("space"), Some((" ", "Space", 32, Some(" "))));
        // A key the build does not model is refused, not guessed at.
        assert_eq!(named_key("F13"), None);
        assert_eq!(named_key(""), None);
    }

    #[test]
    fn key_events_send_text_on_a_character_key_and_none_on_the_rest() {
        // Enter carries its "\r" on the keyDown so Chromium raises the keypress
        // that submits a form; the keyUp never carries text. This is the exact
        // contract the HIGH review finding turned on.
        let enter = key_events("Enter").expect("Enter is a known key");
        assert_eq!(enter.len(), 2);
        assert_eq!(enter[0]["type"], json!("keyDown"));
        assert_eq!(enter[0]["text"], json!("\r"));
        assert_eq!(enter[0]["windowsVirtualKeyCode"], json!(13));
        assert_eq!(enter[1]["type"], json!("keyUp"));
        assert_eq!(enter[1].get("text"), None, "a keyUp must not carry text");

        // Space is the other character key: keyDown carries a single space.
        let space = key_events("space").expect("Space is a known key");
        assert_eq!(space[0]["type"], json!("keyDown"));
        assert_eq!(space[0]["text"], json!(" "));

        // Tab produces no character, so it is a rawKeyDown with no text, or the
        // page would receive a stray character where it expected a tab.
        let tab = key_events("Tab").expect("Tab is a known key");
        assert_eq!(tab[0]["type"], json!("rawKeyDown"));
        assert_eq!(
            tab[0].get("text"),
            None,
            "a non-character key sends no text"
        );
        assert_eq!(tab[1]["type"], json!("keyUp"));
        assert_eq!(tab[1].get("text"), None);

        assert!(key_events("F13").is_none(), "an unknown key has no events");
    }
}
