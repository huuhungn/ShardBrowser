//! The Chrome Web Store's own search, read from its public pages.
//!
//! The store has no public API. Its pages carry their data as JSON in
//! `AF_initDataCallback({... data:[...]})`, one array per extension; only the
//! places used below are relied on, and a page without them is an error of its
//! own, so the interface can send the person to the store instead.

use super::{crx, manifest};
use crate::errcode;
use anyhow::Result;
use base64::Engine;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

const MAX_PAGE_BYTES: u64 = 8 << 20;
const MAX_ICON_BYTES: u64 = 512 << 10;
const ICON_HOST: &str = "https://lh3.googleusercontent.com/";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MarketItem {
    pub id: String,
    pub name: String,
    pub description: String,
    /// On the store's image host; fetched through [`icons`], never by the page.
    pub icon_url: String,
    pub rating: Option<f64>,
    pub ratings: u64,
    pub users: u64,
    /// What it will be able to do, from the manifest the store shows. None when
    /// the store shows none.
    pub access: Option<manifest::Access>,
}

/// What the store finds for some words, or the one extension of a store link or id.
pub async fn search(query: &str, lang: &str) -> Result<Vec<MarketItem>> {
    let mut url = url::Url::parse("https://chromewebstore.google.com/")?;
    let one = super::webstore_id(query.trim());
    match &one {
        Some(id) => url.set_path(&format!("detail/{id}")),
        None => {
            url.path_segments_mut()
                .expect("an https URL has a path")
                .extend(["search", query.trim()]);
            url.query_pairs_mut().append_pair("itemTypes", "EXTENSION");
        }
    }
    url.query_pairs_mut().append_pair("hl", lang);
    let client = super::store_client()?
        .timeout(Duration::from_secs(25))
        .build()?;
    let page = super::download(&client, url.as_str(), MAX_PAGE_BYTES).await?;
    let mut items = read_page(&String::from_utf8_lossy(&page))?;
    // An extension's own page lists related ones too.
    if let Some(id) = one {
        items.retain(|i| i.id == id);
    }
    Ok(items)
}

/// Every extension a store page carries, in the page's order.
fn read_page(html: &str) -> Result<Vec<MarketItem>> {
    let mut blocks = html
        .split("AF_initDataCallback(")
        .skip(1)
        .filter_map(|block| {
            let json = &block[block.find("data:")? + "data:".len()..];
            serde_json::Deserializer::from_str(json)
                .into_iter::<Value>()
                .next()?
                .ok()
        })
        .peekable();
    if blocks.peek().is_none() {
        anyhow::bail!("{}", errcode::code("extensions.marketUnreadable"));
    }
    let mut out = Vec::new();
    for block in blocks {
        collect(&block, &mut out);
    }
    Ok(out)
}

fn collect(v: &Value, out: &mut Vec<MarketItem>) {
    let Some(list) = v.as_array() else { return };
    if let Some(item) = read_item(list) {
        if !out.iter().any(|seen| seen.id == item.id) {
            out.push(item);
        }
        return;
    }
    for x in list {
        collect(x, out);
    }
}

fn read_item(a: &[Value]) -> Option<MarketItem> {
    let text = |i: usize| a.get(i).and_then(Value::as_str);
    let id = text(0).filter(|s| crx::is_id(s))?;
    let icon_url = text(1).filter(|u| u.starts_with(ICON_HOST))?;
    let shown = text(18).and_then(|m| manifest::parse(m).ok());
    // Themes and Chrome apps share the store.
    if shown
        .as_ref()
        .is_some_and(|m| m.get("theme").is_some() || m.get("app").is_some())
    {
        return None;
    }
    Some(MarketItem {
        id: id.to_string(),
        name: text(2)?.to_string(),
        description: text(6).unwrap_or_default().to_string(),
        icon_url: icon_url.to_string(),
        rating: a.get(3).and_then(Value::as_f64),
        ratings: a.get(4).and_then(Value::as_u64).unwrap_or(0),
        users: a.get(14).and_then(Value::as_u64).unwrap_or(0),
        access: shown.as_ref().map(manifest::Access::of),
    })
}

/// Store icons as `data:` URLs. The window may load no outside image, and a
/// request of its own would pass by the Launcher network setting. One that
/// does not load is left out.
pub async fn icons(urls: Vec<String>) -> Result<HashMap<String, String>> {
    static SEEN: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
    let mut out = HashMap::new();
    let mut missing = Vec::new();
    {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let seen = seen.get_or_insert_with(HashMap::new);
        for url in urls.into_iter().filter(|u| u.starts_with(ICON_HOST)) {
            match seen.get(&url) {
                Some(icon) => drop(out.insert(url, icon.clone())),
                None => missing.push(url),
            }
        }
    }
    missing.sort();
    missing.dedup();
    missing.truncate(60);
    let client = super::store_client()?
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut tasks = tokio::task::JoinSet::new();
    for url in missing {
        let client = client.clone();
        tasks.spawn(async move {
            let bytes = super::download(&client, &format!("{url}=s96"), MAX_ICON_BYTES)
                .await
                .ok()?;
            let mime = image_type(&bytes)?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            Some((url, format!("data:{mime};base64,{b64}")))
        });
    }
    while let Some(done) = tasks.join_next().await {
        if let Ok(Some((url, icon))) = done {
            if let Some(seen) = SEEN.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
                seen.insert(url.clone(), icon.clone());
            }
            out.insert(url, icon);
        }
    }
    Ok(out)
}

fn image_type(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        [b'G', b'I', b'F', b'8', ..] => Some("image/gif"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "oeicpkgdngoghobnbjngekclpcmpgpij";

    fn listed(id: &str, manifest: Value) -> Value {
        json!([
            id,
            format!("{ICON_HOST}abc"),
            "EverBee",
            4.1,
            400,
            null,
            "Best sellers on Etsy.",
            null,
            null,
            1,
            null,
            ["productivity/tools", null, 5],
            1,
            1,
            200000,
            null,
            null,
            [1, 2],
            manifest.to_string(),
            "EverBee"
        ])
    }

    fn page(data: Value) -> String {
        format!(
            "<script>AF_initDataCallback({{key: 'ds:0', hash: '1', data:[[1,0]], sideChannel: {{}}}});</script>\
             <script>AF_initDataCallback({{key: 'ds:1', hash: '2', data:{data}, sideChannel: {{}}}});</script>"
        )
    }

    #[test]
    fn a_page_gives_its_extensions_once_and_no_themes() {
        let theme = "b".repeat(32);
        let items = read_page(&page(json!([[[
            [listed(ID, json!({"host_permissions": ["<all_urls>"]}))],
            [listed(&theme, json!({"theme": {}}))],
            [listed(ID, json!({}))],
            [["not-an-id", "x", "y"]],
        ]]])))
        .unwrap();
        assert_eq!(items.len(), 1);
        let it = &items[0];
        assert_eq!((it.id.as_str(), it.name.as_str()), (ID, "EverBee"));
        assert_eq!((it.rating, it.ratings, it.users), (Some(4.1), 400, 200_000));
        assert!(it.access.as_ref().unwrap().all_sites);
    }

    #[test]
    fn a_page_without_results_is_empty_and_one_of_another_shape_is_an_error() {
        assert!(read_page(&page(json!([]))).unwrap().is_empty());
        assert!(read_page("<html>Before you continue</html>").is_err());
    }
}
