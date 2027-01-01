//! Creates many profiles from a file. `preview` says what every row would
//! become and writes nothing; `create` reads the same file again and makes the
//! rows the operator kept, each one whole or not at all.
//!
//! A row that asks for a proxy we cannot use is an error, never a profile
//! without one: that profile would show this computer's own IP. Cookies and a
//! two-factor key we cannot read are only left out, with a warning, because
//! both can be added to the finished profile.

use crate::cookies::Cookie;
use crate::errcode::{code, code_with};
use crate::fingerprints::{self, LibraryEntry};
use crate::import_table::{self, Field, Record, Table};
use crate::profile::{self, StoredProfile};
use crate::proxy::{self, ProxyEntry, ProxyKind};
use crate::two_factor;
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::Path;

/// No proxy is longer; reading one costs more than its length.
const MAX_PROXY: usize = 2048;

/// One row as the dialog shows it: no password, cookie or key in it.
#[derive(Debug, Serialize)]
pub struct PreviewRow {
    row: usize,
    name: String,
    folder: String,
    tags: Vec<String>,
    notes: String,
    /// `socks5://host:port`, without the login; None = no proxy.
    proxy: Option<String>,
    cookies: usize,
    two_factor: bool,
    /// The row cannot be created.
    errors: Vec<String>,
    /// The row is created, but not quite as written.
    warnings: Vec<String>,
    /// To be created unless the operator says otherwise. Not with the real IP,
    /// nor when the columns may have slipped and a secret sits in the notes.
    ticked: bool,
}

#[derive(Debug, Serialize)]
pub struct Preview {
    /// Proves to `create` that the file is still the one shown.
    digest: String,
    /// `row` counts lines of a text file, not rows of a table.
    by_line: bool,
    /// Titles of the columns that hold something and are not used.
    unused: Vec<String>,
    rows: Vec<PreviewRow>,
}

#[derive(Debug, Serialize)]
pub struct Failure {
    row: usize,
    name: String,
    error: String,
}

#[derive(Debug, Serialize)]
pub struct Report {
    created: usize,
    failed: Vec<Failure>,
}

/// What a row says about a proxy outside the two fields that hold it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hint {
    None,
    /// Perhaps an address: too little to refuse the row for.
    Doubt,
    /// Where to leave from: a country, or the id of a saved proxy.
    Exit,
    /// A host or a port in a column of its own.
    Part,
    /// A whole address in a cell that is not read for one.
    Address,
}

#[derive(Debug, Default)]
struct Row {
    number: usize,
    name: String,
    folder: String,
    tags: Vec<String>,
    notes: String,
    proxy: Option<ProxyEntry>,
    cookies: Vec<Cookie>,
    two_factor: Option<String>,
    errors: Vec<String>,
    warnings: Vec<String>,
}

fn read_file(path: &Path) -> Result<(String, Table)> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(import_table::MAX_FILE + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| anyhow!(code("profileImport.cannotOpen")))?;
    if bytes.len() as u64 > import_table::MAX_FILE {
        bail!(code_with(
            "profileImport.fileTooLarge",
            &[("max", &(import_table::MAX_FILE >> 20).to_string())]
        ));
    }
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let table = import_table::read(&bytes)?;
    if table.records.is_empty() {
        bail!(code("profileImport.noRows"));
    }
    Ok((digest, table))
}

pub fn preview(path: &Path) -> Result<Preview> {
    let (digest, table) = read_file(path)?;
    let (rows, unused) = plan(&table)?;
    Ok(Preview {
        digest,
        by_line: table.by_line,
        unused: unused.into_iter().collect(),
        rows: rows
            .into_iter()
            .map(|row| PreviewRow {
                row: row.number,
                name: cut(&row.name),
                folder: cut(&row.folder),
                tags: row.tags,
                notes: cut(&row.notes),
                proxy: row.proxy.as_ref().map(without_login),
                cookies: row.cookies.len(),
                two_factor: row.two_factor.is_some(),
                ticked: row.errors.is_empty()
                    && !["realIp", "cookiesUnreadable", "badTwoFactor"]
                        .iter()
                        .any(|key| {
                            row.warnings
                                .contains(&code(&format!("profileImport.{key}")))
                        }),
                errors: row.errors,
                warnings: row.warnings,
            })
            .collect(),
    })
}

/// Enough of a text to know it by; a cell may hold a megabyte.
fn cut(text: &str) -> String {
    text.chars().take(200).collect()
}

fn without_login(proxy: &ProxyEntry) -> String {
    ProxyEntry {
        username: String::new(),
        password: String::new(),
        ..proxy.clone()
    }
    .to_proxy_server_arg()
}

/// What every record becomes, and the titles that are not used.
fn plan(table: &Table) -> Result<(Vec<Row>, BTreeSet<String>)> {
    let mut taken: HashMap<String, Option<usize>> = profile::existing_profile_names()?
        .into_iter()
        .map(|(_, name)| (name.to_lowercase(), None))
        .collect();
    let mut spelling: HashMap<String, String> = profile::tag_names_in_use()?
        .into_iter()
        .map(|tag| (tag.to_lowercase(), tag))
        .collect();
    let mut unused = BTreeSet::new();
    let mut rows: Vec<Row> = table
        .records
        .iter()
        .map(|record| read_record(record, table, &mut spelling, &mut unused))
        .collect();

    for row in rows.iter_mut().filter(|row| !row.name.is_empty()) {
        match profile::normalize_profile_name(&row.name) {
            Ok(name) => row.name = name,
            Err(error) => {
                row.errors.push(error.to_string());
                continue;
            }
        }
        match taken.get(&row.name.to_lowercase()) {
            Some(None) => row
                .errors
                .push(code_with("profile.nameTaken", &[("name", &row.name)])),
            Some(Some(first)) => row.errors.push(code_with(
                "profileImport.nameRepeated",
                &[("row", &first.to_string())],
            )),
            // A row that cannot be created does not keep its name from another.
            None if row.errors.is_empty() => {
                taken.insert(row.name.to_lowercase(), Some(row.number));
            }
            None => {}
        }
    }
    // Last, so that no name written in the file is given away.
    let mut number = 0;
    for row in rows
        .iter_mut()
        .filter(|row| row.name.is_empty() && row.errors.is_empty())
    {
        while row.name.is_empty() || taken.contains_key(&row.name.to_lowercase()) {
            number += 1;
            row.name = format!("Profile {number}");
        }
        taken.insert(row.name.to_lowercase(), Some(row.number));
        row.warnings.push(code("profileImport.nameGiven"));
    }
    Ok((rows, unused))
}

fn read_record(
    record: &Record,
    table: &Table,
    spelling: &mut HashMap<String, String>,
    unused: &mut BTreeSet<String>,
) -> Row {
    let mut row = Row {
        number: record.number,
        errors: record.problem.iter().cloned().collect(),
        ..Default::default()
    };
    let by_line = table.by_line;
    let (mut kind, mut address, mut key) = ("", "", "");
    let mut hint = Hint::None;
    let (mut unknown, mut stopped, mut after_cookie) = (false, false, false);
    let mut seen = HashSet::new();
    for (title, value) in &record.fields {
        let mut field = Field::of(title);
        // The first of two columns for one thing counts. A second proxy is then
        // like any other sign that the row wants one.
        let read_once = !matches!(
            field,
            Field::Unused | Field::Unknown | Field::ExitHint | Field::ProxyPart
        );
        if read_once && !seen.insert(field as u8) {
            field = match field {
                Field::Proxy | Field::ProxyType => Field::ProxyPart,
                _ => Field::Unused,
            };
        }
        // Cookies in the wrong column, or cut in two at a semicolon.
        let pair = is_pair(value);
        if Field::of(title) != Field::Cookies
            && (is_cookie_json(value) || (!by_line && after_cookie && pair))
        {
            row.errors.push(code("profileImport.cookiesElsewhere"));
            stopped = true;
            break;
        }
        after_cookie = field == Field::Cookies && pair;
        let found = match field {
            Field::Proxy | Field::Cookies => Hint::None,
            // The pages to open at the start may well have a port.
            _ if title.eq_ignore_ascii_case("tab") => value
                .split(|c: char| matches!(c, ',' | ';') || c.is_whitespace())
                .filter(|page| !is_page(page))
                .map(address_in)
                .max()
                .unwrap_or(Hint::None),
            _ => address_in(value),
        };
        hint = hint.max(match field {
            _ if found == Hint::Address => found,
            Field::ProxyPart if is_host_or_port(value) => Hint::Part,
            Field::ProxyPart | Field::ExitHint => Hint::Exit,
            _ => found,
        });
        unknown |= by_line && Field::of(title) == Field::Unknown;
        match field {
            Field::Name => row.name = value.clone(),
            Field::Folder => row.folder = value.replace(char::is_control, " "),
            Field::Notes => row.notes = value.clone(),
            Field::Tags => {
                let tags: Vec<String> = value
                    .split([',', ';', '|', '\n'])
                    .filter(|tag| !tag.trim().is_empty())
                    .take(profile::MAX_TAGS_PER_PROFILE + 1)
                    .map(str::to_string)
                    .collect();
                if tags.len() > profile::MAX_TAGS_PER_PROFILE {
                    row.errors.push(code_with(
                        "profile.tooManyTags",
                        &[("max", &profile::MAX_TAGS_PER_PROFILE.to_string())],
                    ));
                    continue;
                }
                row.tags = profile::canonical_tags(&tags, &[])
                    .into_iter()
                    .map(|tag| spelling.entry(tag.to_lowercase()).or_insert(tag).clone())
                    .collect();
            }
            Field::Proxy => address = value,
            Field::ProxyType => kind = value,
            Field::Cookies => match crate::cookie_import::parse(value) {
                Ok(parsed) => {
                    row.cookies = parsed.cookies;
                    if !parsed.skipped.is_empty() {
                        row.warnings.push(code_with(
                            "profileImport.cookiesSkipped",
                            &[("n", &parsed.skipped.len().to_string())],
                        ));
                    }
                }
                // Cut off, or with other fields inside. In a table the rest of
                // the cookies is in the next columns: do not read, keep or show it.
                Err(_) if value.starts_with(['[', '{']) || value.contains('\n') => {
                    row.errors.push(code("profileImport.cookiesBroken"));
                    if !by_line {
                        stopped = true;
                        break;
                    }
                }
                // Name=Value among them: it does not say which site they are for.
                Err(_) => {
                    hint = hint.max(address_in(value));
                    row.warnings.push(code("profileImport.cookiesUnreadable"));
                }
            },
            Field::TwoFactor => key = value,
            // In a text this may be a secret that lost its key.
            Field::Unknown if by_line => {}
            Field::ExitHint | Field::ProxyPart | Field::Unused | Field::Unknown => {
                unused.insert(title.chars().take(40).collect());
            }
        }
    }
    if unknown {
        row.warnings.push(code("profileImport.unknownField"));
    }
    if !stopped {
        match read_proxy(kind, address, hint) {
            Ok((proxy, warning)) => {
                // Only a file that cannot be about proxies says enough by saying
                // nothing; what looks like an address is no more than a help.
                let unsure = table.may_have_proxies || hint != Hint::None;
                if proxy.is_none() && !says_no_proxy(kind) && unsure && row.errors.is_empty() {
                    row.warnings.push(code("profileImport.realIp"));
                }
                row.proxy = proxy;
                row.warnings.extend(warning);
            }
            Err(error) => row.errors.push(error),
        }
    }
    // The login of the proxy is in one of these.
    if hint == Hint::Address && row.proxy.is_none() {
        row.name.clear();
        row.folder.clear();
        row.tags.clear();
        row.notes.clear();
    }
    if !key.is_empty() {
        if two_factor::is_secret(key) {
            row.two_factor = Some(key.to_string());
        } else {
            row.warnings.push(code("profileImport.badTwoFactor"));
        }
    }
    row
}

/// A proxy whose host can be one: the proxy list takes any text there.
fn parse_proxy(text: &str, default: ProxyKind) -> Option<ProxyEntry> {
    if text.len() > MAX_PROXY || text.contains(char::is_control) {
        return None;
    }
    proxy::parse_single_as(text, default).filter(|proxy| {
        let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
        let ip = proxy.host.trim_matches(['[', ']']);
        ip.parse::<std::net::IpAddr>().is_ok() || proxy.host.chars().all(name)
    })
}

/// `Address` when a proxy is written somewhere in the text: an IP or a protocol
/// with a port, or a host with a port and a login. `Doubt` for less than that.
fn address_in(text: &str) -> Hint {
    let text = text.to_ascii_lowercase();
    let word = text.split_whitespace().map(address_in_word).max();
    word.unwrap_or(Hint::None)
}

fn address_in_word(word: &str) -> Hint {
    let in_host = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
    let is_v4 = |host: &str| host.parse::<std::net::Ipv4Addr>().is_ok();
    let is_v6 = |host: &str| host.parse::<std::net::Ipv6Addr>().is_ok();
    let mut bracketed = word.split('[').skip(1).filter_map(|v6| v6.split_once("]:"));
    if bracketed.any(|(host, _)| is_v6(host)) {
        return Hint::Address;
    }
    let socks = word.contains("://") && (word.contains("socks") || word.contains("ssh:"));
    let scheme = socks || word.contains("http://") || word.contains("https://");
    let mut found = Hint::None;
    if socks || word.split(|c| !in_host(c)).any(is_v4) || is_v6(word.trim_matches(['[', ']'])) {
        found = Hint::Doubt;
    }
    for (at, _) in word.match_indices(':') {
        let (before, after) = (&word[..at], &word[at + 1..]);
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let (port, rest) = after.split_at(digits);
        if !port.parse::<u16>().is_ok_and(|port| port > 0)
            || rest.starts_with(char::is_alphanumeric)
        {
            continue;
        }
        let lead = before.trim_end_matches(in_host);
        let host = &before[lead.len()..];
        if is_v4(host)
            || (scheme && !host.is_empty() && (lead.ends_with("://") || lead.ends_with('@')))
        {
            return Hint::Address;
        }
        // Not the hours of a day.
        let login = rest.strip_prefix(':').and_then(|rest| rest.split_once(':'));
        // A mail address has no password before the @.
        let login = lead.strip_suffix('@').is_some_and(|l| l.contains(':'))
            || login.is_some_and(|(user, _)| user.contains(char::is_alphabetic));
        if host.contains(char::is_alphabetic) {
            if login && host.contains('.') {
                return Hint::Address;
            }
            if login || host.contains('.') || digits > 2 {
                found = Hint::Doubt;
            }
        }
    }
    found
}

/// An address to open. One with a login, or with more after the port than a
/// path, is a proxy.
fn is_page(text: &str) -> bool {
    url::Url::parse(text).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// Cookies as JSON, also when the end is missing.
fn is_cookie_json(text: &str) -> bool {
    text.starts_with(['[', '{']) && text.contains("\"value\"")
}

/// `a=b`, one cookie of a list with the rest cut off.
fn is_pair(text: &str) -> bool {
    !text.contains(';')
        && text
            .split_once('=')
            .is_some_and(|(key, _)| !key.is_empty() && !key.contains(char::is_whitespace))
}

/// What a column named after a part of a proxy holds when it is one; `EU 3`
/// under "Server" is not.
fn is_host_or_port(text: &str) -> bool {
    text.parse::<u16>().is_ok()
        || text.parse::<std::net::IpAddr>().is_ok()
        || (text.contains('.') && !text.contains(char::is_whitespace))
}

fn plain(kind: &str) -> String {
    kind.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn says_no_proxy(kind: &str) -> bool {
    matches!(plain(kind).as_str(), "noproxy" | "none" | "direct")
}

/// The proxy of a row and what had to be assumed about it, or why the row
/// cannot be created. None only when nothing in the row asks for a proxy.
fn read_proxy(
    kind: &str,
    address: &str,
    hint: Hint,
) -> Result<(Option<ProxyEntry>, Option<String>), String> {
    let no_proxy = says_no_proxy(kind);
    let kind = plain(kind);
    // ":::" is a template with nothing filled in.
    let address = if address.chars().all(|c| c == ':') {
        ""
    } else {
        address
    };
    let wanted = match kind.as_str() {
        // An export may still name the last exit of such a profile.
        _ if no_proxy && address.is_empty() && hint < Hint::Part => return Ok((None, None)),
        _ if no_proxy => return Err(code("profileImport.proxyContradicts")),
        "" if address.is_empty() && hint < Hint::Exit => return Ok((None, None)),
        "http" => Some(ProxyKind::Http),
        "https" => Some(ProxyKind::Https),
        "socks5" | "socks5h" => Some(ProxyKind::Socks5),
        "" => None,
        // ssh, or the brand of a provider: only an address that says its own
        // protocol can be used.
        _ if kind == "ssh" || address.is_empty() => {
            return Err(code("profileImport.proxyTypeUnsupported"))
        }
        _ => None,
    };
    if address.is_empty() {
        return Err(code(if hint == Hint::Address {
            "profileImport.proxyElsewhere"
        } else {
            "profileImport.proxyMissing"
        }));
    }
    let read = |default: ProxyKind| parse_proxy(address, default);
    let (Some(proxy), Some(as_http)) = (
        read(wanted.clone().unwrap_or(ProxyKind::Socks5)),
        read(ProxyKind::Http),
    ) else {
        return Err(code("profileImport.proxyUnreadable"));
    };
    let names_kind =
        read(ProxyKind::Socks5).is_some_and(|as_socks5| as_socks5.kind == as_http.kind);
    if !names_kind && wanted.is_none() && !kind.is_empty() {
        return Err(code("profileImport.proxyTypeUnsupported"));
    }
    let warning =
        (wanted.as_ref() != Some(&proxy.kind) && !(names_kind && kind.is_empty())).then(|| {
            let kind = match proxy.kind {
                ProxyKind::Socks5 => "SOCKS5",
                ProxyKind::Http => "HTTP",
                ProxyKind::Https => "HTTPS",
            };
            code_with("profileImport.proxyTypeTaken", &[("type", kind)])
        });
    Ok((Some(proxy), warning))
}

/// Makes the rows `chosen` of the file `preview` read. A row that fails takes
/// back what it wrote and the others go on. `done` hears the count after each.
pub fn create(
    path: &Path,
    digest: &str,
    chosen: &[usize],
    window: Option<&tauri::WebviewWindow>,
    done: impl Fn(usize),
) -> Result<Report> {
    let (found, table) = read_file(path)?;
    if found != digest {
        bail!(code("profileImport.fileChanged"));
    }
    let chosen: HashSet<usize> = chosen.iter().copied().collect();
    let ids: Vec<String> = chosen
        .iter()
        .map(|_| uuid::Uuid::new_v4().to_string())
        .collect();
    // Held to the end: names stay free, and a new profile cannot be started
    // before its cookies and its key are in place.
    let _claim = profile::begin_user_mutation(&ids, &code("profile.actionImportProfiles"))?;
    let (rows, _) = plan(&table)?;
    let library = fingerprints::list_all()?;
    let platform = crate::host_platform();
    let mut report = Report {
        created: 0,
        failed: Vec::new(),
    };
    let rows = rows.iter().filter(|row| chosen.contains(&row.number));
    for (at, (row, id)) in rows.zip(&ids).enumerate() {
        let result = match row.errors.first() {
            Some(error) => Err(anyhow!(error.clone())),
            None => match fingerprints::pick(&library, &platform) {
                Some(template) => save(row, id, template, window),
                None => bail!(code("profileImport.noFingerprints")),
            },
        };
        match result {
            Ok(()) => report.created += 1,
            Err(error) => report.failed.push(Failure {
                row: row.number,
                name: cut(&row.name),
                error: told(&error),
            }),
        }
        done(at + 1);
    }
    crate::notify_store_changed("proxies");
    crate::notify_store_changed("profiles");
    Ok(report)
}

/// The code an error carries; anything else goes to the log only.
fn told(error: &anyhow::Error) -> String {
    let text = error.to_string();
    if text.starts_with("[[shardx:") {
        return text;
    }
    eprintln!("[profile-import] a row was not created: {error:#}");
    code("profileImport.rowFailed")
}

fn save(
    row: &Row,
    id: &str,
    template: &LibraryEntry,
    window: Option<&tauri::WebviewWindow>,
) -> Result<()> {
    let proxy = row.proxy.clone().map(proxy::upsert_dedup).transpose()?;
    let proxy_id = proxy.map(|proxy| proxy.id);
    // When the keys cannot be read, none is added and none can be removed.
    let may_add_key = row.two_factor.is_some() && two_factor::profiles().is_ok();
    let Err(error) = write(row, id, template, window, proxy_id.clone()) else {
        return Ok(());
    };
    let removed = profile::remove(id);
    let key_removed = if may_add_key {
        two_factor::remove(id)
    } else {
        Ok(())
    };
    // An entry that kept the id drawn for this row was not there before it.
    let added = proxy_id.filter(|id| row.proxy.as_ref().is_some_and(|new| new.id == *id));
    let proxy_removed = added.map_or(Ok(()), |id| proxy::delete(&id));
    if let Err(left) = removed.and(key_removed).and(proxy_removed) {
        eprintln!("[profile-import] {id} failed: {error:#}; and is left behind: {left:#}");
        bail!(code("profileImport.rowLeftBehind"));
    }
    Err(error)
}

fn write(
    row: &Row,
    id: &str,
    template: &LibraryEntry,
    window: Option<&tauri::WebviewWindow>,
    proxy_id: Option<String>,
) -> Result<()> {
    // The record comes after the cookies: a crash in between leaves a folder
    // nobody sees instead of a profile without its login.
    if !row.cookies.is_empty() {
        crate::cookies::import(id, &row.cookies)?;
    }
    let mut config = crate::unique_config(window, crate::merge_library_entry(template));
    config.insert("name".into(), row.name.clone().into());
    config.insert("notes".into(), row.notes.clone().into());
    let mut stored: StoredProfile = serde_json::from_value(config.into())?;
    stored.meta.id = id.to_string();
    stored.meta.proxy_id = proxy_id;
    stored.meta.folder = row.folder.clone();
    stored.meta.tags = row.tags.clone();
    profile::save_raw(&mut stored)?;
    if let Some(key) = &row.two_factor {
        two_factor::set(id, key)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;
    use std::cell::Cell;

    const KEY: &str = "JBSWY3DPEHPK3PXP";

    /// A data root of its own with one fingerprint; gone when dropped.
    struct Root {
        dir: tempfile::TempDir,
        _claims: std::sync::MutexGuard<'static, ()>,
        _config: std::sync::MutexGuard<'static, ()>,
    }

    impl Root {
        fn new() -> Self {
            // In this order everywhere, or two tests wait for each other.
            let config = store::config_root_test_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let claims = profile::lifecycle_test_guard();
            let dir = tempfile::tempdir().unwrap();
            store::set_config_root(Some(dir.path().join("config")));
            store::set_data_root(Some(dir.path().join("data")));
            let library = store::fingerprints_dir().unwrap();
            let print = serde_json::json!({
                "name": "fixture",
                "navigator": { "platform": "Windows", "user_agent": "fixture" },
                "screen": { "width": 1920, "height": 1080 },
            });
            std::fs::write(library.join("fixture.json"), print.to_string()).unwrap();
            Self {
                dir,
                _claims: claims,
                _config: config,
            }
        }

        fn file(&self, body: impl AsRef<[u8]>) -> std::path::PathBuf {
            let path = self.dir.path().join("import.csv");
            std::fs::write(&path, body).unwrap();
            path
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            store::set_data_root(None);
            store::set_config_root(None);
        }
    }

    fn proxy_outcome(kind: &str, address: &str, hint: bool) -> String {
        let hint = if hint { Hint::Exit } else { Hint::None };
        match read_proxy(kind, address, hint) {
            Ok((None, None)) => "none".into(),
            Ok((proxy, warning)) => {
                let proxy = proxy.unwrap();
                let sure = if warning.is_some() { "?" } else { "" };
                format!("{}{sure}", without_login(&proxy))
            }
            Err(error) => error
                .trim_start_matches("[[shardx:profileImport.")
                .trim_end_matches("]]")
                .into(),
        }
    }

    /// The rule that matters most here: whatever asks for a proxy either gets
    /// one or is refused.
    #[test]
    fn a_row_that_asks_for_a_proxy_is_never_created_without_one() {
        let login = "203.0.113.1:80:user:pa=ss";
        for (kind, address, hint, expected) in [
            ("", "", false, "none"),
            ("noproxy", "", true, "none"),
            ("No proxy", ":::", false, "none"),
            ("http", login, false, "http://203.0.113.1:80"),
            ("HTTPS", login, false, "https://203.0.113.1:80"),
            (
                "Socks5",
                "[2001:db8::1]:80:user:pass",
                false,
                "socks5://[2001:db8::1]:80",
            ),
            ("", "http://203.0.113.1:80", false, "http://203.0.113.1:80"),
            ("", login, false, "socks5://203.0.113.1:80?"),
            (
                "socks5",
                "http://203.0.113.1:80",
                false,
                "http://203.0.113.1:80?",
            ),
            (
                "brand",
                "http://203.0.113.1:80",
                false,
                "http://203.0.113.1:80?",
            ),
            ("noproxy", login, false, "proxyContradicts"),
            ("", "", true, "proxyMissing"),
            ("http", "", false, "proxyMissing"),
            ("socks5", ":::", false, "proxyMissing"),
            ("ssh", login, false, "proxyTypeUnsupported"),
            (
                "ssh",
                "http://203.0.113.1:80",
                false,
                "proxyTypeUnsupported",
            ),
            ("brand", "", false, "proxyTypeUnsupported"),
            ("brand", login, false, "proxyTypeUnsupported"),
            ("socks4", login, false, "proxyTypeUnsupported"),
            ("http", "ssh://203.0.113.1:22", false, "proxyUnreadable"),
            ("http", "not a proxy", false, "proxyUnreadable"),
            ("http", "203.0.113.1:80-90", false, "proxyUnreadable"),
            ("http", "203.0.113.1:80:u:p\n1", false, "proxyUnreadable"),
        ] {
            assert_eq!(
                proxy_outcome(kind, address, hint),
                expected,
                "{kind} {address} {hint}"
            );
        }
    }

    #[test]
    fn the_preview_names_every_problem_and_shows_no_secret() {
        let root = Root::new();
        std::fs::write(
            profile::path_for("old").unwrap(),
            r#"{"_meta":{"id":"old","tags":["VIP"]},"name":"Taken"}"#,
        )
        .unwrap();
        let path = root.file(format!(
            "name,group,tag,remark,proxytype,proxy,cookie,fakey,password,proxyid\n\
             Shop,QA,vip; new|NEW,hello,http,203.0.113.1:80:user:hidden-1,\"[{{\"\"name\"\":\"\"a\"\",\"\"value\"\":\"\"hidden-2\"\",\"\"domain\"\":\"\"example.com\"\"}},{{}}]\",{KEY},hidden-3,\n\
             TAKEN,,,,,,,,,\n\
             shop,,,,,,a=hidden-4,hidden-5!,,\n\
             ,,,,,,[],,,\n\
             a/b,,,,ssh,,,,,\n\
             Later,,,,,,,,,7\n\
             Later,,,,,,,,,\n"
        ));
        let preview = preview(&path).unwrap();
        assert_eq!(preview.unused, ["password", "proxyid"]);
        let codes = |all: &[String]| {
            all.iter()
                .map(|c| {
                    let c = c.trim_start_matches("[[shardx:");
                    c.trim_end_matches("]]").to_string()
                })
                .collect::<Vec<_>>()
        };
        let found: Vec<_> = preview
            .rows
            .iter()
            .map(|r| (r.row, r.name.as_str(), codes(&r.errors), codes(&r.warnings)))
            .collect();
        let none = Vec::<String>::new;
        let some = |all: &[&str]| all.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            found,
            [
                (
                    2,
                    "Shop",
                    none(),
                    some(&["profileImport.cookiesSkipped|n=1"])
                ),
                (
                    3,
                    "TAKEN",
                    some(&["profile.nameTaken|name=TAKEN"]),
                    some(&["profileImport.realIp"])
                ),
                (
                    4,
                    "shop",
                    some(&["profileImport.nameRepeated|row=2"]),
                    some(&[
                        "profileImport.cookiesUnreadable",
                        "profileImport.realIp",
                        "profileImport.badTwoFactor"
                    ]),
                ),
                (
                    5,
                    "Profile 1",
                    none(),
                    some(&["profileImport.realIp", "profileImport.nameGiven"])
                ),
                (
                    6,
                    "a/b",
                    some(&[
                        "profileImport.proxyTypeUnsupported",
                        "profile.namePathSeparators"
                    ]),
                    none(),
                ),
                // Refused for its proxy, so the next row may have the name.
                (7, "Later", some(&["profileImport.proxyMissing"]), none()),
                (8, "Later", none(), some(&["profileImport.realIp"])),
            ]
        );
        let first = &preview.rows[0];
        assert_eq!(first.proxy.as_deref(), Some("http://203.0.113.1:80"));
        assert_eq!(first.tags, ["VIP", "new"]);
        assert_eq!(
            (first.folder.as_str(), first.notes.as_str()),
            ("QA", "hello")
        );
        assert_eq!((first.cookies, first.two_factor), (1, true));
        let sent = serde_json::to_string(&preview).unwrap();
        assert!(!sent.contains("hidden") && !sent.contains(KEY) && !sent.contains("user"));
        assert_eq!(
            std::fs::read_dir(store::profiles_dir().unwrap())
                .unwrap()
                .count(),
            1
        );
        assert!(proxy::list().unwrap().is_empty());
    }

    fn first_row(root: &Root, body: &str) -> PreviewRow {
        preview(&root.file(body)).unwrap().rows.remove(0)
    }

    #[test]
    fn a_proxy_in_the_wrong_place_is_an_error_of_its_row() {
        let root = Root::new();
        let long = format!("203.0.113.1:80:u:{}", "p".repeat(2048));
        for (titles, cells, expected) in [
            ("ip:port", "203.0.113.1:80", "proxyElsewhere"),
            ("server", "203.0.113.1", "proxyMissing"),
            ("hostname", "gate.example.com", "proxyMissing"),
            ("IP address", "203.0.113.1", "proxyMissing"),
            ("exit", "203.0.113.1:80", "proxyElsewhere"),
            ("exit", "socks5://gate.example.com:80", "proxyElsewhere"),
            ("server", "EU 3", "proxyMissing"),
            (
                "proxytype,host,port",
                "noproxy,203.0.113.1,80",
                "proxyContradicts",
            ),
            (
                "proxytype,exit",
                "noproxy,203.0.113.1:80",
                "proxyContradicts",
            ),
            ("proxytype,ip", "noproxy,203.0.113.1:80", "proxyContradicts"),
            (
                "proxytype,proxy,proxy",
                "noproxy,,203.0.113.1:80",
                "proxyContradicts",
            ),
            ("proxy", "a=b:80", "proxyUnreadable"),
            ("proxy", "my host:80", "proxyUnreadable"),
            ("proxy", &long, "proxyUnreadable"),
        ] {
            let row = first_row(&root, &format!("name,{titles}\nA,{cells}\n"));
            assert_eq!(
                row.errors,
                [code(&format!("profileImport.{expected}"))],
                "{titles}: {cells:.40}"
            );
        }
        // Not proxies, and the last exit of a profile that had none.
        for (titles, cells) in [
            ("time", "14:30"),
            ("created", "2026-01-01 14:30"),
            ("tab", "https://example.com:8443"),
            ("proxytype,ip,countrycode", "noproxy,203.0.113.1,us"),
            ("proxytype,server", "noproxy,EU 3"),
        ] {
            let row = first_row(&root, &format!("name,{titles}\nA,{cells}\n"));
            assert!(row.errors.is_empty(), "{titles}: {:?}", row.errors);
        }
    }

    #[test]
    fn a_row_out_of_step_with_its_titles_never_takes_the_real_ip() {
        let root = Root::new();
        let mut wrong = Vec::new();
        for body in [
            "name,tags,folder,proxy,notes\nA,vip,new,,203.0.113.1:80:u:hidden,\n",
            "name,tags,folder,proxy,notes\nA, \"vip,new\",,203.0.113.1:80:u:hidden,\n",
            "name,folder\nA,u:hidden@gate.example.com:80\n",
            "name,password\nA,203.0.113.1:80:u:hidden\n",
            "folder,name\nA,203.0.113.1:80:u:hidden\n",
            "name,cookie\nA,203.0.113.1:80:u:hidden\n",
            "name,tab\nA,203.0.113.1:80:u:hidden\n",
            "name,tab\nA,http://u:hidden@203.0.113.1:80\n",
            "name,tab\nA,http://203.0.113.1:80:u:hidden\n",
            "name,tab\nA,http://u:hid/den@203.0.113.1:80\n",
            "name,tab\nA,\"https://example.com,203.0.113.1:80:u:hidden\"\n",
        ] {
            let row = first_row(&root, body);
            let shown = serde_json::to_string(&row).unwrap();
            if row.errors != [code("profileImport.proxyElsewhere")] || shown.contains("hidden") {
                wrong.push(format!("{body:?}: {shown}"));
            }
        }
        for address in [
            "socks4://203.0.113.1:1080".to_string(),
            "http://u:p@gate:8080".into(),
            "gate.example.com:80:user:pass".into(),
            "203.0.113.1:80-90".into(),
            "203.0.113.1:80 203.0.113.2:80".into(),
            "old [2001:db8::1]:80:u:p".into(),
            "curl -x http://gate:8080 example.com".into(),
            format!("{} 203.0.113.1:80", "x".repeat(3000)),
        ] {
            let row = first_row(&root, &format!("name,notes\nA,{address}\n"));
            if row.errors != [code("profileImport.proxyElsewhere")] {
                wrong.push(format!("{address:.30}: {:?}", row.errors));
            }
        }
        // Only perhaps one: not refused, and not ticked either.
        for (note, sure) in [
            ("gate:8080", false),
            ("gate:80:user:pass", false),
            ("gate.example.com:80", false),
            ("socks5://gate", false),
            ("203.0.113.1|8080|u|p", false),
            ("last ip 203.0.113.1", false),
            ("[2001:db8::1]", false),
            ("TP.HCM:20 Le Loi", false),
            ("me@gmail.com:2024", false),
            ("TP.HCM:10:30-11:00", false),
            ("call at 10:30", true),
            ("open 9.30:11.00, 10:30-12:45", true),
            ("https://shop.example.com/a?b=1", true),
            ("2027-01-01T10:30:15+07:00", true),
            ("Ca:10:30-11:00", true),
            ("Start:10:30:15", true),
            ("ratio 16:9; version 1.2.3:45", true),
            ("meet @10:30", true),
            ("ops@example.com", true),
            ("00:11:22:33:44:55", true),
        ] {
            let row = first_row(&root, &format!("name,notes\nA,\"{note}\"\n"));
            if !row.errors.is_empty() || row.ticked != sure {
                wrong.push(format!("{note}: {:?} {}", row.errors, row.ticked));
            }
        }
        // With its own proxy a row may say what it likes.
        let row = first_row(
            &root,
            "name,proxy,notes\nA,http://203.0.113.1:80,was 203.0.113.2:80\n",
        );
        assert!(row.errors.is_empty() && row.notes.contains("203.0.113.2"));
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_row_without_a_proxy_in_a_file_with_proxies_waits_for_a_tick() {
        let root = Root::new();
        let ticked = |body: &str| {
            let preview = preview(&root.file(body)).unwrap();
            let real_ip = code("profileImport.realIp");
            preview
                .rows
                .iter()
                .map(|row| {
                    let sent = serde_json::to_value(row).unwrap();
                    (sent["ticked"] == true, row.warnings.contains(&real_ip))
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ticked("name,proxytype,proxy\nA,,203.0.113.1:80\nB,,\nC,noproxy,\nD,ssh,\n"),
            [(true, false), (false, true), (true, false), (false, false)]
        );
        assert_eq!(ticked("name,proxy\nA,\n"), [(false, true)]);
        assert_eq!(ticked("name=A\nproxy=\n"), [(false, true)]);
        assert_eq!(ticked("name\nA\n"), [(true, false)]);
        assert_eq!(
            ticked("name,tab\nA,https://example.com:8443/@shop\n"),
            [(true, false)]
        );
        // The columns have slipped: the key or a cookie may be in the notes.
        for body in [
            "name,tags,2fa,notes\nA,vip,new,JBSWY3DPEHPK3PXP\n",
            "name,2fa\nA,none\n",
            "name,cookie,notes\nA,sid=x; pref=a,b; token=hidden\n",
        ] {
            assert_eq!(ticked(body), [(false, false)], "{body}");
        }
        for body in [
            "name,porxy\nA,gate:8080\n",
            "name,porxy\nA,203.0.113.1|8080|u|p\n",
            "name,porxy\nA,\n",
            "name,proxyid\nA,\n",
            "name,proxyurl\nA,\n",
            "name=A\nporxy=gate\n",
        ] {
            assert_eq!(ticked(body), [(false, true)], "{body}");
        }
        assert_eq!(
            ticked("name,porxy,proxy\nA,x,http://203.0.113.1:80\n"),
            [(true, false)]
        );
    }

    #[test]
    fn cookies_outside_their_column_are_refused_and_not_shown() {
        let root = Root::new();
        let json = "[{\"\"name\"\":\"\"a\"\",\"\"value\"\":\"\"hidden\"\",\"\"domain\"\":\"\"example.com\"\"}";
        for body in [
            format!("name,folder,cookie,notes\nA,vip,new,\"{json}]\"\n"),
            // Cut off as well.
            format!("name,cookie,notes\nA,,\"{json}\"\n"),
            "name;cookie;notes\nA;sid=x; token=hidden\n".into(),
            "name;cookie;notes;proxy;folder\nA;a=1; b=2;;203.0.113.1:80:u:hidden;\n".into(),
            "name;notes;cookie;folder\nA;203.0.113.1:80:u:hidden;sid=x;b=hidden; c=d\n".into(),
        ] {
            let row = first_row(&root, &body);
            let refused = code("profileImport.cookiesElsewhere");
            assert!(row.errors.contains(&refused), "{body} {:?}", row.errors);
            assert!(!serde_json::to_string(&row).unwrap().contains("hidden"));
        }
        for fine in [
            "name;cookie;notes\nA;sid=x; my note\n",
            "name;cookie;notes\nA;\"sid=x; token=y\"; a=b\n",
            "name;notes\nA;a=b\n",
        ] {
            assert!(first_row(&root, fine).errors.is_empty(), "{fine}");
        }
    }

    #[test]
    fn two_text_profiles_without_a_line_between_them_are_refused() {
        let root = Root::new();
        for (body, key) in [
            ("name=A\nname=B\nproxy=http://203.0.113.1:80\n", "name"),
            ("proxy=\nname=A\nproxy=http://203.0.113.1:80\n", "proxy"),
        ] {
            let row = first_row(&root, body);
            let twice = code_with("profileImport.fieldRepeated", &[("field", key)]);
            assert_eq!(row.errors, [twice]);
        }
    }

    #[test]
    fn lines_of_a_cookie_without_quotes_are_not_profiles() {
        let root = Root::new();
        let cookie = "[\n  {\n    \"name\": \"a\",\n    \"value\": \"hidden\",\n  }\n]";
        for body in [
            format!("name,cookie,notes\nFirst,,\nA,{cookie},x\nB,,\n"),
            // Out of step as well.
            format!("name,tags,cookie,notes\nFirst,,,\nA,vip,new,{cookie}\nB,,,\n"),
        ] {
            let preview = preview(&root.file(body)).unwrap();
            assert!(preview.rows[0].errors.is_empty());
            assert_eq!(preview.rows.len(), 2, "nothing below is read");
            assert_eq!(preview.rows[1].errors, [code("profileImport.cookiesOpen")]);
            assert!(!serde_json::to_string(&preview).unwrap().contains("hidden"));
        }
        // Cut off by Excel, but inside its quotes: the next row is whole.
        let cut = preview(&root.file("name,cookie\nA,\"[{\"\"name\"\"\"\nB,\n")).unwrap();
        assert!(!cut.rows[0].errors.is_empty() && cut.rows[1].errors.is_empty());
    }

    #[test]
    fn a_proxy_beside_the_one_of_a_text_profile_is_mentioned() {
        let root = Root::new();
        let row = first_row(
            &root,
            "name=A\nproxy=http://203.0.113.1:80\nexit=203.0.113.2:80\n",
        );
        assert!(row.proxy.is_some());
        assert_eq!(row.warnings, [code("profileImport.unknownField")]);
    }

    #[test]
    fn cookies_that_ran_into_other_fields_refuse_the_row_and_show_nothing() {
        let root = Root::new();
        let spilled = "name,cookie,notes,folder\n\
                       A,[{\"name\":\"a\",\"value\":\"hidden-1\",\"domain\":\"example.com\"}]\n";
        let swallowed = "name=A\ncookie=[\nproxy: 203.0.113.1:80\n";
        for (body, error) in [(spilled, "cookiesOpen"), (swallowed, "cookiesBroken")] {
            let row = first_row(&root, body);
            assert_eq!(row.errors, [code(&format!("profileImport.{error}"))]);
            assert_eq!(row.name, "A");
            assert!(!serde_json::to_string(&row).unwrap().contains("hidden"));
        }
        // A key that lost its name.
        let stray = preview(&root.file(format!("name=A\n{KEY}=\n{KEY}==\n"))).unwrap();
        assert!(!serde_json::to_string(&stray).unwrap().contains(KEY));
        assert!(stray.rows[0]
            .warnings
            .contains(&code("profileImport.unknownField")));
    }

    #[test]
    fn a_row_holds_as_many_tags_as_a_profile() {
        let root = Root::new();
        let tags = |n: usize| {
            (0..n)
                .map(|i| format!("t{i}"))
                .collect::<Vec<_>>()
                .join("|")
        };
        let row = first_row(&root, &format!("name,tags\nA,{}||\n", tags(64)));
        assert_eq!((row.tags.len(), row.errors.len()), (64, 0));
        let row = first_row(&root, &format!("name,tags\nA,{}\n", tags(65)));
        assert!(row.errors[0].contains("profile.tooManyTags"));
        assert!(row.tags.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn a_failed_row_that_cannot_be_removed_says_so() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = Root::new();
        let (_, table) = read_file(&root.file(format!("name,2fa\nA,{KEY}\n"))).unwrap();
        let (rows, _) = plan(&table).unwrap();
        let library = fingerprints::list_all().unwrap();
        std::fs::create_dir_all(store::two_factor_path().unwrap()).unwrap();
        let data = store::user_data_root().unwrap().join("held");
        std::fs::create_dir_all(&data).unwrap();
        let _held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .share_mode(0)
            .open(data.join("file"))
            .unwrap();
        let error = save(&rows[0], "held", &library[0], None).unwrap_err();
        assert!(told(&error).contains("profileImport.rowLeftBehind"));
    }

    #[test]
    fn the_chosen_rows_become_whole_profiles_with_fingerprints_of_their_own() {
        let root = Root::new();
        let path = root.file(format!(
            "name=One\ngroup=QA\ntag=a\nremark=hello\nproxytype=http\nproxy=203.0.113.1:80:user:pass\n\
             cookie=[{{\"name\":\"a\",\"value\":\"1\",\"domain\":\"example.com\"}}]\nfakey={KEY}\n\
             username=me\npassword=hidden-1\nua=Mozilla\n\
             ******\nname=Two\nproxytype=http\nproxy=203.0.113.1:80:user:pass\n\
             ******\nname=Three\n******\nproxytype=ssh\n"
        ));
        let digest = preview(&path).unwrap().digest;
        assert!(create(&path, "other", &[1], None, |_| {})
            .unwrap_err()
            .to_string()
            .contains("fileChanged"));
        let heard = Cell::new(0);
        let report = create(&path, &digest, &[1, 13, 19], None, |n| heard.set(n)).unwrap();
        assert_eq!((report.created, heard.get()), (2, 3));
        assert_eq!(report.failed[0].row, 19);
        assert!(report.failed[0].error.contains("proxyTypeUnsupported"));

        let all = profile::list_all().unwrap();
        assert_eq!(all.len(), 2, "Three was not chosen");
        let one = all.iter().find(|p| p.name == "One").unwrap();
        let two = all.iter().find(|p| p.name == "Two").unwrap();
        assert_eq!((one.folder.as_str(), one.notes.as_str()), ("QA", "hello"));
        assert_eq!(one.tags, ["a"]);
        let proxies = proxy::list().unwrap();
        assert_eq!(proxies.len(), 1, "one connection, one proxy");
        assert_eq!(one.proxy_id.as_ref(), Some(&proxies[0].id));
        assert_eq!(one.proxy_id, two.proxy_id);
        assert_eq!(crate::cookies::export(&one.id).unwrap()[0].value, "1");
        assert!(two_factor::code(&one.id).is_ok());

        let seed = |id: &str| {
            let stored = profile::load_raw(id).unwrap();
            assert_eq!(stored.meta.gpu_preset_id.as_deref(), Some("fixture"));
            assert_eq!(stored.config["timezone"], "auto");
            stored.config["noise"]["canvas"]["seed"].as_u64().unwrap()
        };
        assert_ne!(seed(&one.id), seed(&two.id));
        let record = std::fs::read_to_string(profile::path_for(&one.id).unwrap()).unwrap();
        for lost in ["hidden-1", "Mozilla", KEY, "\"me\""] {
            assert!(!record.contains(lost), "{lost}");
        }
    }

    #[test]
    fn a_row_that_fails_leaves_nothing_and_the_others_go_on() {
        let root = Root::new();
        let path = root.file(format!(
            "name,proxy,cookie,2fa\n\
             Bad,http://203.0.113.1:80,\"[{{\"\"name\"\":\"\"a\"\",\"\"value\"\":\"\"1\"\",\"\"domain\"\":\"\"example.com\"\"}}]\",{KEY}\n\
             Good,http://203.0.113.2:80,,\n"
        ));
        let digest = preview(&path).unwrap().digest;
        // The last thing written for a row is its key: it cannot be kept.
        std::fs::create_dir_all(store::two_factor_path().unwrap()).unwrap();
        let report = create(&path, &digest, &[2, 3], None, |_| {}).unwrap();
        assert_eq!(report.created, 1);
        assert_eq!((report.failed[0].row, report.failed.len()), (2, 1));
        assert!(report.failed[0].error.contains("profileImport.rowFailed"));

        let left = profile::list_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].name, "Good");
        let hosts: Vec<String> = proxy::list().unwrap().into_iter().map(|p| p.host).collect();
        assert_eq!(hosts, ["203.0.113.2"]);
        let data = std::fs::read_dir(store::user_data_root().unwrap()).unwrap();
        assert_eq!(data.count(), 0, "no cookies left behind");
    }

    #[test]
    fn nothing_is_created_without_a_fingerprint_library() {
        let root = Root::new();
        let path = root.file("name,proxy\nA,http://203.0.113.1:80\n");
        let digest = preview(&path).unwrap().digest;
        std::fs::remove_file(store::fingerprints_dir().unwrap().join("fixture.json")).unwrap();
        let error = create(&path, &digest, &[2], None, |_| {}).unwrap_err();
        assert!(error.to_string().contains("noFingerprints"));
        assert!(proxy::list().unwrap().is_empty());
        assert!(preview(&root.file("name\n"))
            .unwrap_err()
            .to_string()
            .contains("noRows"));
    }
}
