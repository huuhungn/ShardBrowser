//! AI snapshots (`browser_aria_snapshot` with `mode: "ai"`): the refs one hands out, the last one
//! taken of each page, and the line diff against it.
//!
//! The page keeps the refs itself, in the injected script of the main frame: `aria-ref=e12` finds
//! the element of the page's latest snapshot, and a new document has none. What lives here is the
//! server's copy, so a bad ref gets a clear error instead of a locator that times out.

use regex_lite::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

/// What to do about a ref the page no longer knows.
const RETAKE: &str =
    "Take a new snapshot with browser_aria_snapshot (mode \"ai\") and use a ref from it.";

static REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[ref=([A-Za-z0-9]+)\]").expect("valid regex"));

/// A ref as `[ref=e12]` shows it (`f1e12` inside a frame): letters and digits only, so it can
/// not change what the `aria-ref=` selector built from it means.
pub fn valid_ref(r: &str) -> bool {
    !r.is_empty() && r.len() <= 32 && r.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The error for a ref that is not well formed.
pub fn bad_ref(r: &str) -> String {
    format!("ref {r:?} is not a ref: use the eN shown as [ref=eN] in a mode \"ai\" snapshot")
}

pub fn gone(r: &str) -> String {
    format!(
        "ref {r} no longer matches an element: it was removed or the page re-rendered. {RETAKE}"
    )
}

/// Snapshots kept in all: the oldest is dropped past this.
const MAX_ENTRIES: usize = 64;
/// A snapshot text longer than this (bytes) is not kept as the base of a diff; its refs still are.
const MAX_TEXT: usize = 2_000_000;

struct Entry {
    /// The document the snapshot was taken of (see `Browser::doc_key`).
    doc: String,
    /// The selector the snapshot was rooted at, empty for the whole page.
    scope: String,
    text: Option<String>,
    /// The refs the page can resolve: those of the latest snapshot.
    refs: HashSet<String>,
    /// When it was taken, to drop the oldest.
    seq: u64,
}

/// The latest `mode: "ai"` snapshot of each (profile, page).
#[derive(Default)]
pub struct Memory(HashMap<(String, String), Entry>, u64);

impl Memory {
    /// Remembers a snapshot and returns the text of the one it replaces, when that was taken of
    /// the same document and scope (otherwise there is nothing to diff against).
    pub fn record(
        &mut self,
        key: (String, String),
        doc: String,
        scope: String,
        text: &str,
    ) -> Option<String> {
        let refs = REF.captures_iter(text).map(|c| c[1].to_owned()).collect();
        self.1 += 1;
        let entry = Entry {
            doc: doc.clone(),
            scope: scope.clone(),
            text: (text.len() <= MAX_TEXT).then(|| text.to_owned()),
            refs,
            seq: self.1,
        };
        let before = self.0.insert(key, entry);
        if self.0.len() > MAX_ENTRIES
            && let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
        {
            self.0.remove(&oldest);
        }
        before
            .filter(|b| b.doc == doc && b.scope == scope)
            .and_then(|b| b.text)
    }

    /// `Ok` when `r` is a ref of the latest snapshot of the page's current document.
    pub fn check_ref(&self, key: &(String, String), doc: &str, r: &str) -> Result<(), String> {
        let Some(entry) = self.0.get(key) else {
            return Err(format!(
                "ref {r}: no mode \"ai\" snapshot of this page was taken yet. {RETAKE}"
            ));
        };
        if entry.doc != doc {
            return Err(format!(
                "ref {r} is stale: the page navigated since its last snapshot. {RETAKE}"
            ));
        }
        if !entry.refs.contains(r) {
            return Err(format!(
                "ref {r} is not in the latest snapshot of this page. {RETAKE}"
            ));
        }
        Ok(())
    }

    /// The text of the page's latest whole-page snapshot while its refs are still good.
    pub fn latest(&self, key: &(String, String), doc: &str) -> Option<String> {
        let entry = self.0.get(key)?;
        (entry.doc == doc && entry.scope.is_empty() && !entry.refs.is_empty())
            .then(|| entry.text.clone())
            .flatten()
    }

    /// A snapshot of another mode replaced the page's refs: none is valid any more. The text
    /// stays as the base of the next diff.
    pub fn drop_refs(&mut self, key: &(String, String)) {
        if let Some(entry) = self.0.get_mut(key) {
            entry.refs.clear();
        }
    }

    pub fn forget(&mut self, profile: &str) {
        self.0.retain(|(p, _), _| p != profile);
    }

    /// A closed tab keeps nothing.
    pub fn forget_page(&mut self, key: &(String, String)) {
        self.0.remove(key);
    }

    /// Drops the profile's snapshots of pages `live` says are gone (a tab the page closed itself).
    pub fn prune(&mut self, profile: &str, live: impl Fn(&str) -> bool) {
        self.0.retain(|(p, page), _| p != profile || live(page));
    }
}

static MEMORY: LazyLock<Mutex<Memory>> = LazyLock::new(Mutex::default);

pub fn record(key: (String, String), doc: String, scope: String, text: &str) -> Option<String> {
    MEMORY.lock().unwrap().record(key, doc, scope, text)
}

pub fn check_ref(key: &(String, String), doc: &str, r: &str) -> Result<(), String> {
    MEMORY.lock().unwrap().check_ref(key, doc, r)
}

pub fn latest(key: &(String, String), doc: &str) -> Option<String> {
    MEMORY.lock().unwrap().latest(key, doc)
}

pub fn drop_refs(key: &(String, String)) {
    MEMORY.lock().unwrap().drop_refs(key);
}

pub fn forget(profile: &str) {
    MEMORY.lock().unwrap().forget(profile);
}

pub fn forget_page(key: &(String, String)) {
    MEMORY.lock().unwrap().forget_page(key);
}

pub fn prune(profile: &str, live: impl Fn(&str) -> bool) {
    MEMORY.lock().unwrap().prune(profile, live);
}

/// The lines of `text` for which `is_match` holds, grep style: `N: line` for a match, `N- line` for
/// the `context` lines around one, `--` between groups. A match without a `[ref=eN]` of its own is
/// followed by the ref of the closest element above it. Returns the number of matches too.
pub fn find(text: &str, is_match: impl Fn(&str) -> bool, context: usize) -> (usize, String) {
    let lines: Vec<&str> = text.lines().collect();
    let hit: Vec<bool> = lines.iter().map(|l| is_match(l)).collect();
    let mut shown = vec![false; lines.len()];
    for at in (0..lines.len()).filter(|&i| hit[i]) {
        shown[at.saturating_sub(context)..(at + context + 1).min(lines.len())].fill(true);
    }
    let mut out = String::new();
    for i in (0..lines.len()).filter(|&i| shown[i]) {
        if i > 0 && !shown[i - 1] && !out.is_empty() {
            out.push_str("--\n");
        }
        let line = lines[i];
        if hit[i] {
            out.push_str(&format!("{}: {line}", i + 1));
            if !REF.is_match(line)
                && let Some(r) = ref_above(&lines, i)
            {
                out.push_str(&format!("  (inside [ref={r}])"));
            }
        } else {
            out.push_str(&format!("{}- {line}", i + 1));
        }
        out.push('\n');
    }
    (hit.iter().filter(|&&h| h).count(), out)
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// The ref of the closest line above `at` that is less indented, which is its parent element.
fn ref_above(lines: &[&str], at: usize) -> Option<String> {
    let mut depth = indent(lines[at]);
    for i in (0..at).rev() {
        let d = indent(lines[i]);
        if d < depth {
            if let Some(c) = REF.captures(lines[i]) {
                return Some(c[1].to_owned());
            }
            depth = d;
        }
    }
    None
}

/// Lines of unchanged text shown around each change.
const CONTEXT: usize = 2;
/// The most cells of the line-by-line comparison table (16 MB of `u32`).
const MAX_CELLS: usize = 4_000_000;

#[derive(Clone, Copy, PartialEq)]
enum Op<'a> {
    Same(&'a str),
    Del(&'a str),
    Add(&'a str),
}

/// The lines that differ between two snapshots, each with up to two unchanged lines around it:
/// `- ` marks a line that went, `+ ` one that came, two spaces one that stayed, `...` the
/// unchanged lines left out. When too much changed to compare, the whole new snapshot, noted.
pub fn diff(old: &str, new: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let Some(ops) = line_ops(&a, &b) else {
        return format!("[diff too large, full snapshot follows]\n{new}");
    };
    let changed = |op: &Op| !matches!(op, Op::Same(_));
    if !ops.iter().any(changed) {
        return "no changes since the previous snapshot".to_owned();
    }
    let keep: Vec<bool> = (0..ops.len())
        .map(|i| {
            let from = i.saturating_sub(CONTEXT);
            ops[from..(i + CONTEXT + 1).min(ops.len())]
                .iter()
                .any(changed)
        })
        .collect();
    let removed = ops.iter().filter(|o| matches!(o, Op::Del(_))).count();
    let added = ops.iter().filter(|o| matches!(o, Op::Add(_))).count();
    let mut out = format!("snapshot diff: {added} lines added, {removed} removed");
    let mut skipped = false;
    for (op, keep) in ops.iter().zip(keep) {
        if !keep {
            skipped = true;
            continue;
        }
        if std::mem::take(&mut skipped) {
            out.push_str("\n...");
        }
        let (mark, line) = match op {
            Op::Same(l) => ("  ", l),
            Op::Del(l) => ("- ", l),
            Op::Add(l) => ("+ ", l),
        };
        out.push('\n');
        out.push_str(mark);
        out.push_str(line);
    }
    if skipped {
        out.push_str("\n...");
    }
    out
}

/// The edit script from `a` to `b`: the common head and tail as they are, a longest common
/// subsequence of what lies between. `None` when that is more than `MAX_CELLS` to compare.
fn line_ops<'a>(a: &[&'a str], b: &[&'a str]) -> Option<Vec<Op<'a>>> {
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (ma, mb) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    let mut ops: Vec<Op> = a[..head].iter().map(|l| Op::Same(l)).collect();
    // shortcut: a quadratic table, so a big rewrite gets no diff; upgrade to Myers if that shows.
    if ma.len().saturating_mul(mb.len()) > MAX_CELLS {
        return None;
    }
    let w = mb.len() + 1;
    let mut table = vec![0u32; (ma.len() + 1) * w];
    for i in (0..ma.len()).rev() {
        for j in (0..mb.len()).rev() {
            table[i * w + j] = if ma[i] == mb[j] {
                table[(i + 1) * w + j + 1] + 1
            } else {
                table[(i + 1) * w + j].max(table[i * w + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < ma.len() && j < mb.len() {
        if ma[i] == mb[j] {
            ops.push(Op::Same(ma[i]));
            (i, j) = (i + 1, j + 1);
        } else if table[(i + 1) * w + j] >= table[i * w + j + 1] {
            ops.push(Op::Del(ma[i]));
            i += 1;
        } else {
            ops.push(Op::Add(mb[j]));
            j += 1;
        }
    }
    ops.extend(ma[i..].iter().map(|l| Op::Del(l)));
    ops.extend(mb[j..].iter().map(|l| Op::Add(l)));
    ops.extend(a[a.len() - tail..].iter().map(|l| Op::Same(l)));
    Some(ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> (String, String) {
        ("p".to_owned(), "page".to_owned())
    }

    #[test]
    fn find_shows_matches_with_context_and_the_ref_above() {
        let tree = "- main:\n  - heading \"Sign in\" [ref=e1]\n  - form [ref=e2]:\n    - text: Email\n    - textbox [ref=e3]\n    - button \"Go\" [ref=e4]\n  - link \"Help\" [ref=e5]";
        let re = |p: &str| Regex::new(p).unwrap();
        let (n, out) = find(tree, |l| re("(?i)sign").is_match(l), 1);
        assert_eq!(n, 1);
        assert_eq!(
            out,
            "1- - main:\n2: \u{20}\u{20}- heading \"Sign in\" [ref=e1]\n3- \u{20}\u{20}- form [ref=e2]:\n"
        );
        // A line without a ref of its own names the element it sits in.
        let (_, out) = find(tree, |l| re("Email").is_match(l), 0);
        assert_eq!(out, "4:     - text: Email  (inside [ref=e2])\n");
        // Two matches whose contexts touch are one group; apart, they are told apart by --.
        let (n, out) = find(tree, |l| re("button|heading").is_match(l), 0);
        assert_eq!(n, 2);
        assert_eq!(out.matches("--").count(), 1);
        let (n, out) = find(tree, |l| re("button|textbox").is_match(l), 0);
        assert_eq!((n, out.contains("--")), (2, false));
        assert_eq!(
            find(tree, |l| re("nothing").is_match(l), 2),
            (0, String::new())
        );
        // A match that is also in the context of the one before it is still a match.
        let (n, out) = find(tree, |l| re("ref=e[12]\\]").is_match(l), 1);
        assert_eq!(n, 2, "{out}");
        assert!(
            out.contains("2:   - heading") && out.contains("3:   - form"),
            "{out}"
        );
        assert!(!out.contains("3- "), "{out}");
    }

    #[test]
    fn the_latest_snapshot_is_searchable_only_while_its_refs_are_good() {
        let mut memory = Memory::default();
        memory.record(key(), "doc".into(), String::new(), TREE);
        assert_eq!(memory.latest(&key(), "doc").as_deref(), Some(TREE));
        assert_eq!(memory.latest(&key(), "other"), None);
        memory.drop_refs(&key());
        assert_eq!(memory.latest(&key(), "doc"), None);
        memory.record(key(), "doc".into(), "#form".into(), TREE);
        assert_eq!(memory.latest(&key(), "doc"), None);
    }

    const TREE: &str =
        "- main:\n  - button \"Save\" [ref=e1]\n  - link \"Home\" [ref=e2]\n  - textbox [ref=e3]";

    #[test]
    fn an_unchanged_snapshot_has_no_diff() {
        assert_eq!(diff(TREE, TREE), "no changes since the previous snapshot");
    }

    #[test]
    fn a_diff_lists_only_what_changed_with_context() {
        let long: String = (0..20).map(|i| format!("- row {i}\n")).collect();
        let new = long.replace("- row 10\n", "- row ten [ref=e9]\n");
        let d = diff(&long, &new);
        assert_eq!(
            d,
            "snapshot diff: 1 lines added, 1 removed\n...\n  - row 8\n  - row 9\n- - row 10\n+ - row ten [ref=e9]\n  - row 11\n  - row 12\n..."
        );
    }

    #[test]
    fn a_diff_marks_added_and_removed_lines() {
        let new = TREE.replace("  - link \"Home\" [ref=e2]\n", "");
        let new = format!("{new}\n  - heading \"Done\" [ref=e4]");
        let d = diff(TREE, &new);
        assert!(d.contains("- \u{20}\u{20}- link \"Home\" [ref=e2]"), "{d}");
        assert!(d.ends_with("+   - heading \"Done\" [ref=e4]"), "{d}");
        assert!(
            d.starts_with("snapshot diff: 1 lines added, 1 removed"),
            "{d}"
        );
    }

    #[test]
    fn a_huge_change_returns_the_new_snapshot_whole() {
        let old: String = (0..2500).map(|i| format!("old {i}\n")).collect();
        let new: String = (0..2500).map(|i| format!("new {i}\n")).collect();
        let d = diff(&old, &new);
        assert_eq!(d, format!("[diff too large, full snapshot follows]\n{new}"));
    }

    #[test]
    fn the_memory_is_bounded() {
        let mut m = Memory::default();
        for i in 0..MAX_ENTRIES + 10 {
            m.record(
                ("p".into(), format!("page{i}")),
                "d".into(),
                String::new(),
                TREE,
            );
        }
        assert_eq!(m.0.len(), MAX_ENTRIES);
        // The oldest went, the newest stayed.
        assert!(
            m.check_ref(&("p".into(), "page0".into()), "d", "e1")
                .is_err()
        );
        let newest = ("p".into(), format!("page{}", MAX_ENTRIES + 9));
        assert_eq!(m.check_ref(&newest, "d", "e1"), Ok(()));
        // A text too big to diff against is not kept, its refs are.
        let big = format!("{TREE}\n{}", "x".repeat(MAX_TEXT));
        assert_eq!(m.record(key(), "d".into(), String::new(), &big), None);
        assert_eq!(m.record(key(), "d".into(), String::new(), TREE), None);
        assert_eq!(m.check_ref(&key(), "d", "e1"), Ok(()));
    }

    #[test]
    fn closed_tabs_are_dropped() {
        let mut m = Memory::default();
        let other = ("p".to_owned(), "other".to_owned());
        let elsewhere = ("q".to_owned(), "page".to_owned());
        for k in [key(), other.clone(), elsewhere.clone()] {
            m.record(k, "d".into(), String::new(), TREE);
        }
        m.forget_page(&key());
        assert!(m.check_ref(&key(), "d", "e1").is_err());
        m.prune("p", |page| page != "other");
        assert!(m.check_ref(&other, "d", "e1").is_err());
        assert_eq!(m.check_ref(&elsewhere, "d", "e1"), Ok(()));
    }

    #[test]
    fn refs_are_read_from_the_snapshot() {
        let mut m = Memory::default();
        m.record(key(), "d1".into(), String::new(), TREE);
        for r in ["e1", "e2", "e3"] {
            assert_eq!(m.check_ref(&key(), "d1", r), Ok(()));
        }
    }

    #[test]
    fn a_ref_needs_a_snapshot_of_this_document() {
        let mut m = Memory::default();
        let none = m.check_ref(&key(), "d1", "e1").unwrap_err();
        assert!(none.contains("no mode \"ai\" snapshot"), "{none}");
        m.record(key(), "d1".into(), String::new(), TREE);
        let unknown = m.check_ref(&key(), "d1", "e7").unwrap_err();
        assert!(unknown.contains("not in the latest snapshot"), "{unknown}");
        let stale = m.check_ref(&key(), "d2", "e1").unwrap_err();
        assert!(
            stale.contains("stale") && stale.contains("Take a new snapshot"),
            "{stale}"
        );
        // Another page has its own.
        let other = ("p".to_owned(), "other".to_owned());
        assert!(m.check_ref(&other, "d1", "e1").is_err());
    }

    #[test]
    fn a_new_document_resets_the_diff_base() {
        let mut m = Memory::default();
        assert_eq!(m.record(key(), "d1".into(), String::new(), TREE), None);
        assert_eq!(
            m.record(key(), "d1".into(), String::new(), "- x [ref=e9]"),
            Some(TREE.to_owned())
        );
        // The page navigated: the last snapshot is of another document.
        assert_eq!(m.record(key(), "d2".into(), String::new(), TREE), None);
        // A snapshot of another scope is no base either.
        assert_eq!(m.record(key(), "d2".into(), "#form".into(), TREE), None);
    }

    #[test]
    fn another_snapshot_mode_drops_the_refs_and_keeps_the_text() {
        let mut m = Memory::default();
        m.record(key(), "d1".into(), String::new(), TREE);
        m.drop_refs(&key());
        assert!(m.check_ref(&key(), "d1", "e1").is_err());
        assert_eq!(
            m.record(key(), "d1".into(), String::new(), TREE),
            Some(TREE.to_owned())
        );
    }

    #[test]
    fn a_stopped_profile_is_forgotten() {
        let mut m = Memory::default();
        m.record(key(), "d1".into(), String::new(), TREE);
        m.forget("p");
        assert!(m.check_ref(&key(), "d1", "e1").is_err());
    }

    #[test]
    fn only_plain_refs_are_valid() {
        for ok in ["e1", "e12", "f1e3"] {
            assert!(valid_ref(ok), "{ok}");
        }
        for bad in [
            "",
            "e 1",
            "e1 >> nth=0",
            "e1]",
            "aria-ref=e1",
            &"e".repeat(40),
        ] {
            assert!(!valid_ref(bad), "{bad}");
        }
    }
}
