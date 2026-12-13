//! What the last launch of a profile resolved.
//!
//! A profile stores a template, and "auto" for whatever the proxy decides; the
//! values a page really sees are settled at launch. They are recorded when the
//! browser starts, so the interface and the local API can show them without a
//! new lookup.

use crate::proxy::GeoInfo;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Every field is optional on disk: a record from an older build, or one cut
/// short, still loads.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LastLaunch {
    /// `@<unix seconds>`, like the other stamps of the profile record; set when
    /// the launch is recorded.
    pub resolved_at: String,
    /// Where the auto values came from: `proxy-live`, `cached-snapshot`,
    /// `country-tag`, `direct-live` or `host`; empty when nothing was auto.
    pub source: String,
    /// The proxy the launch went through; empty for a direct launch.
    pub proxy_id: String,
    pub timezone: String,
    /// `navigator.language`.
    pub locale: String,
    pub icu_locale: String,
    pub languages: Vec<String>,
    /// Names of the locally installed voices the page can list.
    pub voices: Vec<String>,
    /// Rounded to two decimals (about a kilometre): enough to tell places apart.
    /// Not recorded for a launch without a proxy: that is the real location.
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// Where the proxy exited at launch; empty when the lookup failed or there
    /// was no proxy.
    pub exit_ip: String,
    /// ISO 3166-1 alpha-2, upper case.
    pub exit_country: String,
}

/// Where a profile's traffic leaves from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit {
    pub ip: String,
    /// ISO 3166-1 alpha-2, upper case; empty when unknown.
    pub country: String,
}

/// Seconds in a `@<unix seconds>` stamp; 0 when it is not one.
pub fn stamp(s: &str) -> u64 {
    s.strip_prefix('@')
        .and_then(|secs| secs.parse().ok())
        .unwrap_or(0)
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .filter(|s| *s != "auto")
        .unwrap_or_default()
        .to_string()
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// Read the launch's settled values out of the config handed to the engine
/// (after the auto fields were resolved), plus the exit the proxy lookup found.
pub fn capture(
    cfg: &Map<String, Value>,
    exit: Option<&GeoInfo>,
    source: &str,
    proxy_id: Option<&str>,
) -> LastLaunch {
    let nav = cfg.get("navigator");
    // A launch without a proxy resolves to where this computer really is, and
    // that place is not written down.
    let geo = cfg
        .get("geolocation")
        .filter(|g| g["mode"] == "manual" && proxy_id.is_some());
    let coord = |k: &str| geo.and_then(|g| g[k].as_f64()).map(round2);
    LastLaunch {
        resolved_at: String::new(),
        source: source.to_string(),
        proxy_id: proxy_id.unwrap_or_default().to_string(),
        timezone: text(cfg.get("timezone")),
        locale: text(nav.and_then(|n| n.get("language"))),
        icu_locale: text(cfg.get("icu_locale")),
        languages: nav
            .and_then(|n| n["languages"].as_array())
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default(),
        voices: cfg
            .get("speech")
            .and_then(|s| s["voices"].as_array())
            .map(|list| {
                list.iter()
                    .filter(|v| v["local_service"].as_bool() == Some(true))
                    .filter_map(|v| v["name"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        latitude: coord("latitude"),
        longitude: coord("longitude"),
        exit_ip: exit.map(|g| g.ip.clone()).unwrap_or_default(),
        exit_country: exit
            .map(|g| g.country_code.to_ascii_uppercase())
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exit() -> GeoInfo {
        GeoInfo {
            ip: "203.0.113.9".into(),
            country: "United States".into(),
            country_code: "us".into(),
            region: String::new(),
            city: String::new(),
            isp: String::new(),
            timezone: "America/Los_Angeles".into(),
            latitude: 34.0522,
            longitude: -118.2437,
            provider: String::new(),
        }
    }

    fn resolved_config() -> Map<String, Value> {
        json!({
            "timezone": "Pacific/Honolulu",
            "icu_locale": "en-US",
            "navigator": { "language": "en-US", "languages": ["en-US", "en"] },
            "geolocation": { "mode": "manual", "latitude": 21.30694, "longitude": -157.85833, "accuracy": 50.0 },
            "speech": { "voices": [
                { "name": "Microsoft Zira", "lang": "en-US", "local_service": true, "is_default": true },
                { "name": "Google US English", "lang": "en-US", "local_service": false, "is_default": false }
            ] }
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn the_settled_values_and_the_exit_are_captured_with_the_place_rounded() {
        let got = capture(
            &resolved_config(),
            Some(&exit()),
            "proxy-live",
            Some("proxy-1"),
        );
        assert_eq!(got.timezone, "Pacific/Honolulu");
        assert_eq!(got.locale, "en-US");
        assert_eq!(got.icu_locale, "en-US");
        assert_eq!(got.languages, ["en-US", "en"]);
        assert_eq!(
            got.voices,
            ["Microsoft Zira"],
            "network voices are not listed"
        );
        assert_eq!((got.latitude, got.longitude), (Some(21.31), Some(-157.86)));
        assert_eq!(
            (got.exit_ip.as_str(), got.exit_country.as_str()),
            ("203.0.113.9", "US")
        );
        assert_eq!(
            (got.source.as_str(), got.proxy_id.as_str()),
            ("proxy-live", "proxy-1")
        );
    }

    #[test]
    fn a_launch_without_a_proxy_never_records_the_real_location() {
        let got = capture(&resolved_config(), None, "direct-live", None);
        assert_eq!((got.latitude, got.longitude), (None, None));
        assert_eq!(got.timezone, "Pacific/Honolulu");
    }

    #[test]
    fn a_stamp_reads_its_seconds_and_anything_else_is_zero() {
        assert_eq!(stamp("@1767225600"), 1_767_225_600);
        assert_eq!(stamp("2026-01-01"), 0);
        assert_eq!(stamp(""), 0);
    }

    #[test]
    fn an_unresolved_sentinel_or_a_missing_exit_leaves_the_field_empty() {
        let cfg = json!({ "timezone": "auto", "navigator": { "language": "auto" } });
        let got = capture(cfg.as_object().unwrap(), None, "", None);
        assert_eq!(got.timezone, "");
        assert_eq!(got.locale, "");
        assert_eq!((got.latitude, got.exit_ip.as_str()), (None, ""));
    }

    #[test]
    fn a_record_from_an_older_build_still_loads_and_a_round_trip_is_exact() {
        let old: LastLaunch = serde_json::from_str(r#"{"timezone":"UTC"}"#).unwrap();
        assert_eq!(old.timezone, "UTC");
        assert!(old.voices.is_empty() && old.exit_ip.is_empty());

        let full = capture(&resolved_config(), Some(&exit()), "proxy-live", None);
        let back: LastLaunch =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back, full);
    }
}
