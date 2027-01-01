//! Reads a CSV of profiles into rows of named fields. What a field means is
//! decided in `profile_import.rs`; this file only knows which names it has to
//! look for.
//!
//! A cell may hold a password or a cookie, so an error names a row, never text.

use crate::errcode::{code, code_with};
use anyhow::{anyhow, bail, Result};
use std::iter::Peekable;
use std::str::Chars;

pub const MAX_FILE: u64 = 32 << 20;
pub const MAX_ROWS: usize = 1000;
const MAX_CELL: usize = 1 << 20;
/// Bytes of a column title: every row carries them along.
const MAX_TITLE: usize = 256;
const MAX_COLUMNS: usize = 256;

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
    /// The field a column title stands for; None for an unknown one.
    fn known(title: &str) -> Option<Self> {
        // `name=` starts a text of key=value lines: its secrets are no names.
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
            "2fa" | "2fakey" | "twofactor" | "twofactorkey" => Self::TwoFactor,
            "proxyid" | "proxyurl" | "ip" | "countrycode" | "regioncode" | "citycode" => {
                Self::ExitHint
            }
            "host" | "port" | "hostname" | "hostport" | "server" | "ipaddress" | "ipport" => {
                Self::ProxyPart
            }
            "platform" | "username" | "password" | "ua" | "resolution" | "id" => Self::Unused,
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
    /// Row of the table, as spreadsheets count them.
    pub number: usize,
    /// Title and value of every field that has one.
    pub fields: Vec<(String, String)>,
    /// Error code of a part of the row that has no meaning.
    pub problem: Option<String>,
}

#[derive(Debug)]
pub struct Table {
    /// True when a title, even of an empty column, is about proxies or unknown.
    pub may_have_proxies: bool,
    pub records: Vec<Record>,
}

pub fn read(bytes: &[u8]) -> Result<Table> {
    // An .xlsx, and the old .xls.
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        bail!(code("profileImport.excel"));
    }
    let text = crate::settings::decode_text(bytes);
    // A file in an older code page would lose letters of names and passwords.
    if text.contains(['\u{fffd}', '\0']) {
        bail!(code("profileImport.notUtf8"));
    }
    let separator = separator(&text)?.ok_or_else(|| anyhow!(code("profileImport.noHeader")))?;
    let (rows, cut_off) = delimited(&text, separator)?;
    let mut table = table(rows)?;
    if let (true, Some(last)) = (cut_off, table.records.last_mut()) {
        last.problem = Some(code("profileImport.cookiesOpen"));
    }
    Ok(table)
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
    let (number, titles) = rows.next().unwrap_or_default();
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
                    Some(title) if !title.is_empty() => {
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
        may_have_proxies: titles
            .iter()
            .any(|title| !title.trim().is_empty() && Field::of(title).hints_at_proxy()),
        records,
    })
}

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

#[cfg(test)]
mod tests {
    use super::*;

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
            (b"name=A\nproxy=203.0.113.1:80\n******\n", "noHeader"),
            (b"name=\n2fa=JBSWY3DPEHPK3PXP\n", "noHeader"),
            (b"\xD0\xCF\x11\xE0\xA1", "excel"),
            (b"PK\x03\x04", "excel"),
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
        let long = format!("name\n{}\n", "A".repeat(MAX_CELL + 1));
        assert!(error(long.as_bytes()).contains("cellTooLong|row=2"));
        let wide = format!("name{}\n", ",".repeat(MAX_COLUMNS + 1));
        assert!(error(wide.as_bytes()).contains("tooManyColumns|row=1"));
        // Every row carries the titles along.
        let title = "a".repeat(257);
        assert!(error(format!("name,{title}\nA,B\n").as_bytes()).contains("cellTooLong|row=1"));
    }
}
