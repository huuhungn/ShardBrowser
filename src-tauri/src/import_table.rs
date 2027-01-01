//! Reads a file of profiles into rows of named fields: a CSV, or the text and
//! Excel files made for AdsPower's bulk create
//! (https://help.adspower.com/docs/Bulk-Create).
//!
//! The Excel mapping follows the documented field names and was not checked
//! against a file AdsPower exported. What a field means is decided in
//! `profile_import.rs`; this file only knows which names it has to look for.
//!
//! A cell may hold a password or a cookie, so an error names a row, never text.

use crate::errcode::{code, code_with};
use anyhow::{anyhow, bail, Result};
use std::io::{Cursor, Read};
use std::iter::Peekable;
use std::str::Chars;

pub const MAX_FILE: u64 = 32 << 20;
pub const MAX_ROWS: usize = 1000;
const MAX_CELL: usize = 1 << 20;
/// Bytes of a column title or a key: every row carries them along.
const MAX_TITLE: usize = 256;
const MAX_COLUMNS: usize = 256;
/// Unpacked size of one part of an .xlsx, and of all its cells together: a few
/// kilobytes can unpack to gigabytes, and every cell may repeat one long text.
const MAX_UNPACKED: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Folder,
    Tags,
    Notes,
    Proxy,
    ProxyType,
    Cookies,
    TwoFactor,
    /// Says the row wants another exit without giving a proxy we can use.
    ExitHint,
    /// Holds a proxy, or a part of one, where we do not read it.
    ProxyPart,
    Unused,
    /// A title nobody knows; what it holds may still be a proxy.
    Unknown,
}

impl Field {
    /// The field a column title or a key stands for; None for an unknown one.
    fn known(title: &str) -> Option<Self> {
        if title.contains('=') {
            return None;
        }
        let plain: String = title
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        Some(match plain.as_str() {
            "name" | "profilename" => Self::Name,
            "folder" | "group" | "groupname" => Self::Folder,
            "tag" | "tags" => Self::Tags,
            "note" | "notes" | "remark" | "remarks" => Self::Notes,
            "proxy" => Self::Proxy,
            "proxytype" => Self::ProxyType,
            "cookie" | "cookies" => Self::Cookies,
            "fakey" | "2fa" | "2fakey" | "twofactor" | "twofactorkey" => Self::TwoFactor,
            "proxyid" | "proxyurl" | "ip" | "countrycode" | "regioncode" | "citycode" => {
                Self::ExitHint
            }
            "host" | "port" | "hostname" | "hostport" | "server" | "ipaddress" | "ipport" => {
                Self::ProxyPart
            }
            "tab" | "platform" | "username" | "password" | "ipchecker" | "ua" | "resolution"
            | "id" | "accid" | "serialnumber" => Self::Unused,
            _ => return None,
        })
    }

    /// A misspelled proxy column must not end in a profile without a proxy.
    pub fn of(title: &str) -> Self {
        Self::known(title).unwrap_or_else(|| {
            let title = title.to_lowercase();
            if title.contains("prox") || title.contains("sock") {
                Self::ProxyPart
            } else {
                Self::Unknown
            }
        })
    }

    /// Whether a file with this field may be about proxies.
    fn hints_at_proxy(self) -> bool {
        matches!(
            self,
            Self::Proxy | Self::ProxyType | Self::ProxyPart | Self::ExitHint | Self::Unknown
        )
    }
}

#[derive(Debug, Default)]
pub struct Record {
    /// Row of the sheet, or line of the text file the profile starts on.
    pub number: usize,
    /// Title and value of every field that has one.
    pub fields: Vec<(String, String)>,
    /// Error code of a part of the row that has no meaning.
    pub problem: Option<String>,
}

#[derive(Debug)]
pub struct Table {
    /// True when `Record::number` counts lines, not rows.
    pub by_line: bool,
    /// True when a title, even of an empty column, is about proxies or unknown.
    pub may_have_proxies: bool,
    pub records: Vec<Record>,
}

pub fn read(bytes: &[u8]) -> Result<Table> {
    if bytes.starts_with(b"PK\x03\x04") {
        return table(xlsx(bytes)?);
    }
    // The old .xls, which is also what a password turns an .xlsx into.
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        bail!(code("profileImport.oldExcel"));
    }
    let text = crate::settings::decode_text(bytes);
    // A file in an older code page would lose letters of names and passwords.
    if text.contains(['\u{fffd}', '\0']) {
        bail!(code("profileImport.notUtf8"));
    }
    if !is_blocks(&text) {
        if let Some(separator) = separator(&text)? {
            let (rows, cut_off) = delimited(&text, separator)?;
            let mut table = table(rows)?;
            if let (true, Some(last)) = (cut_off, table.records.last_mut()) {
                last.problem = Some(code("profileImport.cookiesOpen"));
            }
            return Ok(table);
        }
    }
    blocks(&text)
}

fn too_many_rows() -> anyhow::Error {
    anyhow!(code_with(
        "profileImport.tooManyRows",
        &[("max", &MAX_ROWS.to_string())]
    ))
}

fn at_row(key: &str, number: usize) -> String {
    code_with(key, &[("row", &number.to_string())])
}

fn is_blank(cells: &[String]) -> bool {
    cells.iter().all(|cell| cell.trim().is_empty())
}

/// The number of each row and its cells.
type Rows = Vec<(usize, Vec<String>)>;

/// Rows of cells under a row of titles.
fn table(rows: Rows) -> Result<Table> {
    let mut rows = rows.into_iter();
    let titles = rows
        .next()
        .filter(|(_, titles)| titles.iter().any(|title| Field::known(title).is_some()))
        .ok_or_else(|| anyhow!(code("profileImport.noHeader")))?;
    let (number, titles) = titles;
    if titles.iter().any(|title| title.len() > MAX_TITLE) {
        bail!(at_row("profileImport.cellTooLong", number));
    }
    let records = rows
        .map(|(number, cells)| {
            let mut record = Record {
                number,
                ..Default::default()
            };
            for (at, cell) in cells.into_iter().enumerate() {
                let value = cell.trim();
                if value.is_empty() {
                    continue;
                }
                match titles.get(at).map(|title| title.trim()) {
                    Some(title) if !title.is_empty() && value == NO_RESULT => {
                        record.problem = Some(code_with(
                            "profileImport.formulaEmpty",
                            &[("column", title)],
                        ));
                    }
                    Some(title) if !title.is_empty() && title != NO_RESULT => {
                        record.fields.push((title.into(), value.into()));
                    }
                    // Usually a comma in a text without quotes: every cell
                    // after it is in the wrong column.
                    _ => record.problem = Some(code("profileImport.cellWithoutTitle")),
                }
            }
            record
        })
        .collect();
    Ok(Table {
        by_line: false,
        may_have_proxies: titles
            .iter()
            .any(|title| !title.trim().is_empty() && Field::of(title).hints_at_proxy()),
        records,
    })
}

// ---- CSV ----

/// The separator that gives the most titles we know; None when none gives any.
fn separator(text: &str) -> Result<Option<char>> {
    let mut best = (0, None);
    for candidate in [',', ';', '\t'] {
        let mut chars = text.chars().peekable();
        let mut number = 1;
        let header = loop {
            match next_row(&mut chars, candidate, number)? {
                Some((cells, _)) if is_blank(&cells) => number += 1,
                found => break found.unwrap_or_default().0,
            }
        };
        let known = header
            .iter()
            .filter(|title| Field::known(title).is_some())
            .count();
        if known > best.0 {
            best = (known, Some(candidate));
        }
    }
    Ok(best.1)
}

/// The rows, and whether they end early: cookies without quotes around them run
/// into the next columns and rows, and where they end is a guess.
fn delimited(text: &str, separator: char) -> Result<(Rows, bool)> {
    let mut chars = text.chars().peekable();
    let mut rows = Vec::new();
    let mut number = 1;
    while let Some((mut cells, open)) = next_row(&mut chars, separator, number)? {
        if !is_blank(&cells) {
            let open = open.filter(|_| !rows.is_empty());
            cells.truncate(open.unwrap_or(cells.len()));
            rows.push((number, cells));
            // The titles are a row too.
            if rows.len() > MAX_ROWS + 1 {
                return Err(too_many_rows());
            }
            if open.is_some() {
                return Ok((rows, true));
            }
        }
        number += 1;
    }
    Ok((rows, false))
}

/// Whether a cell is the start of JSON and not all of it; `[shop] A` is neither.
fn opens_json(cell: &str) -> bool {
    let cell = cell.trim();
    let inside = cell.trim_start_matches(|c: char| matches!(c, '[' | '{') || c.is_whitespace());
    inside.len() < cell.len()
        && (inside.is_empty() || inside.starts_with('"'))
        && serde_json::from_str::<serde::de::IgnoredAny>(cell).is_err()
}

/// One row as spreadsheets count them: a line break inside quotes stays in it.
/// With it the first cell, if any, that has the start of JSON outside quotes.
fn next_row(
    chars: &mut Peekable<Chars>,
    separator: char,
    number: usize,
) -> Result<Option<(Vec<String>, Option<usize>)>> {
    if chars.peek().is_none() {
        return Ok(None);
    }
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut had_quotes = Vec::new();
    while let Some(c) = chars.next() {
        if quoted {
            if c != '"' || chars.next_if_eq(&'"').is_some() {
                cell.push(c);
            } else {
                quoted = false;
            }
        } else if c == '"' && cell.is_empty() {
            quoted = true;
            had_quotes.push(cells.len());
        } else if c == separator {
            cells.push(std::mem::take(&mut cell));
            if cells.len() > MAX_COLUMNS {
                bail!(at_row("profileImport.tooManyColumns", number));
            }
        } else if c == '\n' || c == '\r' {
            if c == '\r' {
                chars.next_if_eq(&'\n');
            }
            break;
        } else {
            cell.push(c);
        }
        if cell.len() > MAX_CELL {
            bail!(at_row("profileImport.cellTooLong", number));
        }
    }
    if quoted {
        bail!(at_row("profileImport.openQuote", number));
    }
    cells.push(cell);
    let open = (0..cells.len()).find(|at| !had_quotes.contains(at) && opens_json(&cells[*at]));
    Ok(Some((cells, open)))
}

// ---- AdsPower text: blocks of `key=value` between lines of asterisks ----

fn is_separator(line: &str) -> bool {
    line.len() >= 6 && line.chars().all(|c| c == '*')
}

/// `key=value`, when the key may be one.
fn key_value(line: &str) -> Option<(&str, &str)> {
    line.split_once('=').filter(|(key, _)| {
        key.len() <= MAX_TITLE
            && key
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-'))
    })
}

/// Asked before the header of a CSV is looked for: a first line such as
/// `remark=a, proxy`, or the words above the first block, may hold titles. In a
/// CSV such a line is inside quotes, which open at the start of a cell.
fn is_blocks(text: &str) -> bool {
    let mut quoted = false;
    text.lines().any(|line| {
        let found =
            !quoted && key_value(line.trim()).is_some_and(|(key, _)| Field::known(key).is_some());
        let mut before = ',';
        for c in line.chars() {
            // A quote right after another is the second half of a `""`.
            if c == '"' && (quoted || matches!(before, ',' | ';' | '\t' | '"')) {
                quoted = !quoted;
            }
            before = c;
        }
        found
    })
}

fn blocks(text: &str) -> Result<Table> {
    let mut records: Vec<Record> = Vec::new();
    let mut record = Record::default();
    let (mut any_key, mut may_have_proxies) = (false, false);
    // Brackets of the cookies above that are still open.
    let mut open = 0;
    for (line, number) in text.lines().zip(1..) {
        let trimmed = line.trim();
        if is_separator(trimmed) {
            close_block(&mut records, std::mem::take(&mut record))?;
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if record.number == 0 {
            record.number = number;
        }
        let key = key_value(trimmed);
        let known = key.filter(|(key, _)| Field::known(key).is_some());
        any_key |= known.is_some();
        if let (None, Some((title, cookies))) = (known, record.fields.last_mut()) {
            let json = cookies.starts_with(['[', '{']);
            let more = if json {
                open > 0
            } else {
                // One more line of a cookies.txt, which has seven fields.
                line.matches('\t').count() >= 6 || line.starts_with('#')
            };
            if Field::of(title) == Field::Cookies && more {
                open += brackets(line);
                cookies.push('\n');
                cookies.push_str(line);
                if cookies.len() > MAX_CELL {
                    bail!(at_row("profileImport.cellTooLong", record.number));
                }
                continue;
            }
        }
        // An unknown key is one word; "1. If you use ... ip=" is a sentence.
        match known.or_else(|| key.filter(|(key, _)| !key.trim().contains(' '))) {
            Some(_) if record.fields.len() >= MAX_COLUMNS => {
                bail!(at_row("profileImport.tooManyColumns", record.number))
            }
            Some((key, value)) if value.len() <= MAX_CELL => {
                open = brackets(value);
                let field = Field::of(key);
                may_have_proxies |= field.hints_at_proxy();
                // Two profiles without a line between them: one would get the
                // proxy of the other.
                if matches!(field, Field::Name | Field::Proxy)
                    && record.fields.iter().any(|(key, _)| Field::of(key) == field)
                {
                    record.problem = Some(code_with(
                        "profileImport.fieldRepeated",
                        &[("field", key.trim())],
                    ));
                }
                record.fields.push((key.trim().into(), value.trim().into()));
            }
            Some(_) => bail!(at_row("profileImport.cellTooLong", record.number)),
            // It may be the proxy, written in a way this does not read.
            None => {
                record.problem.get_or_insert_with(|| {
                    code_with("profileImport.badLine", &[("line", &number.to_string())])
                });
            }
        }
    }
    close_block(&mut records, record)?;
    if !any_key {
        bail!(code("profileImport.noHeader"));
    }
    Ok(Table {
        by_line: true,
        may_have_proxies,
        records,
    })
}

fn close_block(records: &mut Vec<Record>, mut record: Record) -> Result<()> {
    record.fields.retain(|(_, value)| !value.is_empty());
    if !record.fields.is_empty() || record.problem.is_some() {
        records.push(record);
        if records.len() > MAX_ROWS {
            return Err(too_many_rows());
        }
    }
    Ok(())
}

/// Brackets a line of JSON opens, less those it closes. No text in JSON goes on
/// over the end of its line.
fn brackets(line: &str) -> i64 {
    let (mut open, mut inside, mut escaped) = (0, false, false);
    for c in line.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = inside,
            '"' => inside = !inside,
            '[' | '{' if !inside => open += 1,
            ']' | '}' if !inside => open -= 1,
            _ => {}
        }
    }
    open
}

// ---- Excel ----

type Xml<'a> = quick_xml::Reader<&'a [u8]>;
type Zip<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

/// Stands for the result of a formula that the file does not have. No text in
/// XML can hold this character.
const NO_RESULT: &str = "\0";

fn bad_excel() -> anyhow::Error {
    anyhow!(code("profileImport.badExcel"))
}

/// Rows of the first sheet that shows.
fn xlsx(bytes: &[u8]) -> Result<Rows> {
    let mut zip = Zip::new(Cursor::new(bytes)).map_err(|_| bad_excel())?;
    let workbook = part(&mut zip, "xl/workbook.xml")?.ok_or_else(bad_excel)?;
    let links = part(&mut zip, "xl/_rels/workbook.xml.rels")?.unwrap_or_default();
    let sheet = first_sheet(&workbook, &links)?;
    let shared = match part(&mut zip, "xl/sharedStrings.xml")? {
        Some(xml) => shared_strings(&xml)?,
        None => Vec::new(),
    };
    let sheet = part(&mut zip, &sheet)?.ok_or_else(bad_excel)?;
    sheet_rows(&sheet, &shared)
}

fn part(zip: &mut Zip, name: &str) -> Result<Option<String>> {
    let file = match zip.by_name(name) {
        Ok(file) => file,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(_) => return Err(bad_excel()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_UNPACKED as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad_excel())?;
    if bytes.len() > MAX_UNPACKED {
        return Err(bad_excel());
    }
    Ok(Some(crate::settings::decode_text(&bytes)))
}

fn next_event<'a>(xml: &mut Xml<'a>) -> Result<quick_xml::events::Event<'a>> {
    xml.read_event().map_err(|_| bad_excel())
}

fn attribute(element: &quick_xml::events::BytesStart, name: &str) -> Option<String> {
    let found = element.attributes().flatten().find(|a| a.key.0 == name)?;
    let value = found.normalized_value(quick_xml::XmlVersion::Implicit1_0);
    value.ok().map(|value| value.into_owned())
}

/// Adds the text an event carries; entities come as events of their own.
fn push_text(text: &mut String, event: &quick_xml::events::Event) -> Result<()> {
    use quick_xml::events::Event;
    match event {
        Event::Text(part) => text.push_str(&part.xml10_content()),
        Event::CData(part) => text.push_str(&part.xml10_content()),
        Event::GeneralRef(entity) => match entity.resolve_char_ref().map_err(|_| bad_excel())? {
            Some(c) => text.push(c),
            None => text.push_str(
                quick_xml::escape::resolve_predefined_entity(entity).ok_or_else(bad_excel)?,
            ),
        },
        _ => {}
    }
    Ok(())
}

fn first_sheet(workbook: &str, links: &str) -> Result<String> {
    use quick_xml::events::Event;
    let mut xml = Xml::from_str(workbook);
    let link = loop {
        match next_event(&mut xml)? {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == "sheet" => {
                if attribute(&e, "state").is_none_or(|state| state == "visible") {
                    break attribute(&e, "r:id");
                }
            }
            Event::Eof => return Err(bad_excel()),
            _ => {}
        }
    };
    let mut xml = Xml::from_str(links);
    loop {
        match next_event(&mut xml)? {
            Event::Start(e) | Event::Empty(e)
                if e.local_name().as_ref() == "Relationship"
                    && link.is_some()
                    && attribute(&e, "Id") == link =>
            {
                let target = attribute(&e, "Target").ok_or_else(bad_excel)?;
                return Ok(match target.strip_prefix('/') {
                    Some(from_root) => from_root.into(),
                    None => format!("xl/{target}"),
                });
            }
            Event::Eof => return Err(bad_excel()),
            _ => {}
        }
    }
}

fn shared_strings(xml: &str) -> Result<Vec<String>> {
    use quick_xml::events::Event;
    let mut xml = Xml::from_str(xml);
    let mut all = Vec::new();
    let mut text = String::new();
    // Not inside `rPh`, the reading aid of a Japanese text.
    let (mut inside, mut phonetic) = (false, false);
    loop {
        match next_event(&mut xml)? {
            Event::Start(e) => match e.local_name().as_ref() {
                "t" => inside = !phonetic,
                "rPh" => phonetic = true,
                _ => {}
            },
            Event::End(e) => match e.local_name().as_ref() {
                "t" => inside = false,
                "rPh" => phonetic = false,
                "si" => all.push(std::mem::take(&mut text)),
                _ => {}
            },
            Event::Empty(e) if e.local_name().as_ref() == "si" => all.push(String::new()),
            Event::Eof => return Ok(all),
            event if inside => {
                push_text(&mut text, &event)?;
                if text.len() > MAX_CELL {
                    return Err(bad_excel());
                }
            }
            _ => {}
        }
    }
}

/// `"AB12"` is column 27, counted from 0.
fn column(reference: &str) -> Option<usize> {
    let letters = reference
        .bytes()
        .take_while(u8::is_ascii_uppercase)
        .take(4)
        .fold(0, |at, letter| at * 26 + usize::from(letter - b'A') + 1);
    letters.checked_sub(1)
}

/// Always above the row before: the number is how a row is chosen later.
fn row_number(row: &quick_xml::events::BytesStart, before: usize) -> usize {
    attribute(row, "r")
        .and_then(|r| r.parse::<u32>().ok())
        .map(|r| r as usize)
        .filter(|r| *r > before)
        .unwrap_or(before + 1)
}

fn sheet_rows(xml: &str, shared: &[String]) -> Result<Rows> {
    use quick_xml::events::Event;
    let mut xml = Xml::from_str(xml);
    let mut rows = Vec::new();
    let (mut number, mut cells) = (0, Vec::new());
    let (mut at, mut next, mut kind) = (0, 0, String::new());
    let mut text = String::new();
    let (mut inside, mut phonetic) = (false, false);
    let (mut formula, mut result) = (false, false);
    let mut unpacked = 0;
    loop {
        match next_event(&mut xml)? {
            Event::Start(e) => match e.local_name().as_ref() {
                "row" => {
                    number = row_number(&e, number);
                    next = 0;
                }
                "c" => {
                    at = attribute(&e, "r").and_then(|r| column(&r)).unwrap_or(next);
                    next = at + 1;
                    kind = attribute(&e, "t").unwrap_or_default();
                    text.clear();
                    (formula, result) = (false, false);
                }
                "f" => formula = true,
                "v" | "t" => (inside, result) = (!phonetic, true),
                "rPh" => phonetic = true,
                _ => {}
            },
            Event::End(e) => match e.local_name().as_ref() {
                "v" | "t" => inside = false,
                "rPh" => phonetic = false,
                "c" => {
                    let value = match kind.as_str() {
                        "s" if !text.is_empty() => text
                            .trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|at| shared.get(at))
                            .ok_or_else(bad_excel)?,
                        // Excel marks a result that is an empty text as one.
                        _ if formula && text.trim().is_empty() && !(result && kind == "str") => {
                            NO_RESULT
                        }
                        _ => &text,
                    };
                    unpacked += value.len();
                    if unpacked > MAX_UNPACKED {
                        return Err(bad_excel());
                    }
                    if value.trim().is_empty() {
                        continue;
                    }
                    if at >= MAX_COLUMNS {
                        bail!(at_row("profileImport.tooManyColumns", number));
                    }
                    if value.len() > MAX_CELL {
                        bail!(at_row("profileImport.cellTooLong", number));
                    }
                    if cells.len() <= at {
                        cells.resize(at + 1, String::new());
                    }
                    // How Excel writes a carriage return.
                    cells[at] = value.replace("_x000D_", "");
                }
                "row" if !cells.is_empty() => {
                    rows.push((number, std::mem::take(&mut cells)));
                    if rows.len() > MAX_ROWS + 1 {
                        return Err(too_many_rows());
                    }
                }
                _ => {}
            },
            Event::Empty(e) if e.local_name().as_ref() == "f" => formula = true,
            Event::Empty(e) if e.local_name().as_ref() == "v" => result = true,
            // `<c/>` has no value, but the next cell stands after it.
            Event::Empty(e) if e.local_name().as_ref() == "c" => {
                next = attribute(&e, "r").and_then(|r| column(&r)).unwrap_or(next) + 1;
            }
            Event::Empty(e) if e.local_name().as_ref() == "row" => {
                number = row_number(&e, number);
            }
            Event::Eof => return Ok(rows),
            event if inside => push_text(&mut text, &event)?,
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    fn fields(table: &Table) -> Vec<(usize, Vec<(&str, &str)>)> {
        table
            .records
            .iter()
            .map(|r| {
                let fields = r.fields.iter().map(|(k, v)| (k.as_str(), v.as_str()));
                (r.number, fields.collect())
            })
            .collect()
    }

    fn error(bytes: &[u8]) -> String {
        read(bytes).unwrap_err().to_string()
    }

    pub(crate) fn packed(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in parts {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    const WORKBOOK: &str = r#"<workbook xmlns:r="x"><sheets><sheet name="Old" state="hidden" r:id="rId1"/><sheet name="Import" r:id="rId2"/><sheet name="Help" r:id="rId1"/></sheets></workbook>"#;
    const LINKS: &str = r#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>"#;

    pub(crate) fn workbook(shared: &str, rows: &str) -> Vec<u8> {
        packed(&[
            ("xl/workbook.xml", WORKBOOK),
            ("xl/_rels/workbook.xml.rels", LINKS),
            ("xl/sharedStrings.xml", &format!("<sst>{shared}</sst>")),
            ("xl/worksheets/sheet1.xml", "<worksheet/>"),
            (
                "xl/worksheets/sheet2.xml",
                &format!("<worksheet><sheetData>{rows}</sheetData></worksheet>"),
            ),
        ])
    }

    #[test]
    fn a_csv_is_read_with_any_separator_encoding_and_quoting() {
        let text = "Name;Group;Notes;Cookie\r\n\"Shop; 1\";QA;\"said \"\"hi\"\"\nthere\";\r\n\r\nShop 2;;;x\r\n";
        let expected = vec![
            (
                2,
                vec![
                    ("Name", "Shop; 1"),
                    ("Group", "QA"),
                    ("Notes", "said \"hi\"\nthere"),
                ],
            ),
            (4, vec![("Name", "Shop 2"), ("Cookie", "x")]),
        ];
        let utf16: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        for bytes in [
            text.as_bytes().to_vec(),
            format!("\u{feff}{text}").into_bytes(),
            utf16,
        ] {
            let read = read(&bytes).unwrap();
            assert!(!read.by_line);
            assert_eq!(fields(&read), expected);
        }
        for separator in [",", "\t"] {
            let text = format!("name{separator}proxy type\nA{separator}http\n");
            assert_eq!(
                fields(&read(text.as_bytes()).unwrap()),
                [(2, vec![("name", "A"), ("proxy type", "http")])]
            );
        }
        assert_eq!(
            fields(&read(b"name\nA\n").unwrap()),
            [(2, vec![("name", "A")])]
        );
    }

    #[test]
    fn a_csv_that_cannot_be_trusted_says_why() {
        for (text, key) in [
            (&b""[..], "noHeader"),
            (b"Shop 1,203.0.113.1:80\n", "noHeader"),
            (b"name\n\"A\nB\n", "openQuote|row=2"),
            (b"name\n\xC4n\n", "notUtf8"),
            (b"\xD0\xCF\x11\xE0\xA1", "oldExcel"),
            (b"PK\x03\x04 cut off", "badExcel"),
        ] {
            let found = error(text);
            assert!(found.contains(&format!("profileImport.{key}")), "{found}");
        }
        // A comma in a text without quotes moves every later cell.
        let moved = read(b"name,cookie,proxy\nA,[1,2],203.0.113.1:80\n").unwrap();
        assert!(moved.records[0]
            .problem
            .as_ref()
            .unwrap()
            .contains("cellWithoutTitle"));
    }

    #[test]
    fn the_caps_hold() {
        let rows = |n: usize| format!("name\n{}", "A\n".repeat(n));
        assert_eq!(read(rows(MAX_ROWS).as_bytes()).unwrap().records.len(), 1000);
        assert!(error(rows(MAX_ROWS + 1).as_bytes()).contains("tooManyRows|max=1000"));
        let blocks = "name=A\n******\n".repeat(MAX_ROWS + 1);
        assert!(error(blocks.as_bytes()).contains("tooManyRows"));
        let long = format!("name\n{}\n", "A".repeat(MAX_CELL + 1));
        assert!(error(long.as_bytes()).contains("cellTooLong|row=2"));
        let wide = format!("name{}\n", ",".repeat(MAX_COLUMNS + 1));
        assert!(error(wide.as_bytes()).contains("tooManyColumns|row=1"));
        // Every row carries the titles along.
        let title = "a".repeat(257);
        assert!(error(format!("name,{title}\nA,B\n").as_bytes()).contains("cellTooLong|row=1"));
        let key = read(format!("name=A\n{title}=1\n").as_bytes()).unwrap();
        assert!(key.records[0].problem.as_ref().unwrap().contains("badLine"));
        let fields = "name=A\n".repeat(MAX_COLUMNS + 1);
        assert!(error(fields.as_bytes()).contains("tooManyColumns|row=1"));
    }

    #[test]
    fn adspower_text_is_not_taken_for_a_csv() {
        let many = ",".repeat(MAX_COLUMNS + 1);
        for text in [
            format!("remark=a{many}\nproxy=203.0.113.1:80\n"),
            "remark=a, proxy, name\nproxy=203.0.113.1:80\n".into(),
            "Fill in name, proxy, remark\n******\nremark=a\nproxy=203.0.113.1:80\n".into(),
            "Fill in name, proxy, remark\nremark=a\nproxy=203.0.113.1:80\n".into(),
            "Fill in name, proxy\nor remark\nremark=a\nproxy=203.0.113.1:80\n".into(),
        ] {
            let read = read(text.as_bytes()).unwrap();
            assert!(read.by_line, "{text}");
            let last = read.records.last().unwrap();
            assert_eq!(last.fields[1].0, "proxy");
        }
        // A note of a CSV may look like one of its lines.
        for note in [
            "username=x\npassword=1\nip=2",
            "a \"\"b\"\", c\n******\npassword=example",
        ] {
            let read = read(format!("name,notes,proxy\nA,\"{note}\",\n").as_bytes()).unwrap();
            assert!(!read.by_line, "{note}");
            assert_eq!(read.records.len(), 1);
        }
    }

    #[test]
    fn adspower_text_is_read_block_by_block() {
        let text =
            "name=Shop 1\nremark=a=b\nproxytype=http\nproxy=203.0.113.1:80:u:p=1\nproxyurl=\n\
                    cookie=[\n  {\"name\":\"sid\",\n   \"value\":\"x=1\"}\n]\nua=Mozilla\n\
                    ************************************\n\n\
                    fakey=JBSWY3DPEHPK3PXP\ncookie=.example.com\tTRUE\t/\tTRUE\t0\ta\t1\n\
                    .example.com\tTRUE\t/\tTRUE\t0\tb\t2\nproxytype=noproxy\n******\n";
        let read = read(text.as_bytes()).unwrap();
        assert!(read.by_line);
        assert!(read.records.iter().all(|r| r.problem.is_none()));
        assert_eq!(
            fields(&read),
            [
                (
                    1,
                    vec![
                        ("name", "Shop 1"),
                        ("remark", "a=b"),
                        ("proxytype", "http"),
                        ("proxy", "203.0.113.1:80:u:p=1"),
                        ("cookie", "[\n  {\"name\":\"sid\",\n   \"value\":\"x=1\"}\n]"),
                        ("ua", "Mozilla"),
                    ]
                ),
                (
                    13,
                    vec![
                        ("fakey", "JBSWY3DPEHPK3PXP"),
                        (
                            "cookie",
                            ".example.com\tTRUE\t/\tTRUE\t0\ta\t1\n.example.com\tTRUE\t/\tTRUE\t0\tb\t2"
                        ),
                        ("proxytype", "noproxy"),
                    ]
                ),
            ]
        );
    }

    /// Cookies that never end must not take the proxy below them along.
    #[test]
    fn a_line_nobody_understands_is_a_problem_not_a_loss() {
        let read = |text: &str| read(text.as_bytes()).unwrap().records.remove(0);
        let odd = read("name=A\nproxy: 203.0.113.1:80\n");
        assert!(odd.problem.unwrap().contains("badLine|line=2"));
        let described = read("proxytype Required, enter the type\nname=A\n");
        assert!(described.problem.unwrap().contains("badLine|line=1"));
        let open = read("cookie=[{\nproxy=203.0.113.1:80\n");
        assert_eq!(open.fields[1].0, "proxy");
        let whole = "{\n \"cookies\": [\n  {\n   \"value\": \"}]\\\"\"\n  }\n ]\n}";
        let pretty = read(&format!("cookie={whole}\nname=A\n"));
        assert_eq!(pretty.problem, None);
        assert_eq!(pretty.fields[0].1, whole);
        let row = ".example.com\tTRUE\t/\tTRUE\t0\ta\t1";
        let tab = read(&format!("cookie={row}\nproxy:\t203.0.113.1:80\n"));
        assert!(tab.problem.unwrap().contains("badLine|line=2"));
        let after = read("cookie=a=1; b=2\nproxi=203.0.113.1:80\n");
        assert_eq!(Field::of(&after.fields[1].0), Field::ProxyPart);
    }

    #[test]
    fn an_xlsx_gives_the_first_visible_sheet_by_its_own_row_numbers() {
        let shared =
            "<si><t>name</t></si><si><r><t>pro</t></r><r><t>xy</t></r><rPh><t>no</t></rPh></si>\
                      <si><t xml:space=\"preserve\">R&amp;D &#55;</t></si><si/>";
        let rows = r#"<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c><c r="D1" t="inlineStr"><is><t>notes</t></is></c></row>
            <row r="2"/><row r="5"><c r="A5" t="s"><v>2</v></c><c r="B5" s="1"/><c r="C5" t="str"><f>A1&amp;B1</f><v>203.0.113.1:80</v></c><c r="D5" t="inlineStr"><is><t>a_x000D_
b</t></is></c></row>
            <row r="6"><c r="A6" s="2"/><c r="C6" t="s"><v>3</v></c></row><row r="5"><c><v>42</v></c></row>"#;
        let read = read(&workbook(shared, rows)).unwrap();
        assert!(!read.by_line);
        assert_eq!(
            fields(&read),
            [
                (
                    5,
                    vec![
                        ("name", "R&D 7"),
                        ("proxy", "203.0.113.1:80"),
                        ("notes", "a\nb"),
                    ]
                ),
                (7, vec![("name", "42")]),
            ]
        );
    }

    /// Spreadsheet libraries write formulas and leave the results to Excel.
    #[test]
    fn a_formula_without_a_result_is_a_problem_of_its_row() {
        let sheet = |cell: &str| {
            let rows = format!(
                r#"<row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row><row><c><v>1</v></c>{cell}</row>"#
            );
            let shared = "<si><t>name</t></si><si><t>proxy</t></si>";
            read(&workbook(shared, &rows)).unwrap().records.remove(0)
        };
        let formula = r#"<f>"http://203.0.113.1:80"</f>"#;
        for cell in [
            format!("<c>{formula}<v/></c>"),
            format!("<c>{formula}<v></v></c>"),
            format!("<c t=\"str\">{formula}</c>"),
            "<c><f t=\"shared\" si=\"0\"/></c>".into(),
        ] {
            let problem = sheet(&cell).problem.unwrap_or_default();
            assert!(problem.contains("formulaEmpty|column=proxy"), "{cell}");
        }
        // Excel did work this one out: to an empty text.
        let blank = sheet("<c t=\"str\"><f>IF(A2=1,\"\",A2)</f><v></v></c>");
        assert_eq!((blank.problem, blank.fields.len()), (None, 1));
    }

    #[test]
    fn an_xlsx_that_unpacks_to_too_much_is_refused() {
        // One part far over the limit, in a file of a few kilobytes.
        let bomb = workbook("", &" ".repeat(MAX_UNPACKED + 1));
        assert!(bomb.len() < 1 << 20);
        assert!(error(&bomb).contains("badExcel"));
        // One text under it, used by every cell.
        let text = format!(
            "<si><t>name</t></si><si><t>{}</t></si>",
            "A".repeat(MAX_CELL)
        );
        let cells = "<c t=\"s\"><v>1</v></c>".repeat(MAX_COLUMNS);
        let rows = format!("<row><c t=\"s\"><v>0</v></c></row><row>{cells}</row>");
        assert!(error(&workbook(&text, &rows)).contains("badExcel"));
        // Spaces cost as much to read as letters.
        let blank = text.replace('A', " ");
        assert!(error(&workbook(&blank, &rows)).contains("badExcel"));
        let long = text.replacen('A', "  ", 1);
        let once = "<row><c t=\"s\"><v>0</v></c></row><row><c t=\"s\"><v>1</v></c></row>";
        assert!(error(&workbook(&long, once)).contains("badExcel"));
        // An entity of its own is not followed.
        let entity = workbook("<si><t>name&lol;</t></si>", "");
        assert!(error(&entity).contains("badExcel"));
        let missing = r#"<row><c t="s"><v>9</v></c></row>"#;
        assert!(error(&workbook("", missing)).contains("badExcel"));
    }
}
