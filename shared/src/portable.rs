use serde::{Deserialize, Serialize};

/// Decrypted, machine-independent cookie — the form stored inside a snapshot so
/// it can be re-encrypted with the target machine's key on restore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableCookie {
    pub domain: String,
    pub name: String,
    pub value: String,
    #[serde(default = "default_path")]
    pub path: String,
    /// Unix seconds; None = session cookie.
    #[serde(default)]
    pub expires: Option<f64>,
    #[serde(default)]
    pub secure: bool,
    #[serde(default, alias = "httpOnly")]
    pub http_only: bool,
    /// "Strict" | "Lax" | "None" | "unspecified" (case-insensitive).
    #[serde(default, alias = "sameSite")]
    pub same_site: Option<String>,
    /// CHIPS partition key — the top-level site a partitioned cookie is scoped
    /// to (empty for an unpartitioned cookie). It's part of the Chromium cookie
    /// row's UNIQUE index, so it must round-trip or a partitioned cookie would
    /// collide with (or widen into) the unpartitioned scope on restore.
    #[serde(default)]
    pub top_frame_site_key: String,
    /// Unique-index component — 1 unless the cookie was set in a cross-site
    /// context. `None` on legacy snapshots → written as 1 (the old default).
    #[serde(default)]
    pub has_cross_site_ancestor: Option<i64>,
    /// Unique-index components. `None` on legacy snapshots → derived from
    /// `secure` on write, matching the old rebuild behavior.
    #[serde(default)]
    pub source_scheme: Option<i64>,
    #[serde(default)]
    pub source_port: Option<i64>,
}

fn default_path() -> String {
    "/".to_string()
}

// Hand-written (not derived) so `path` defaults to "/" like the serde default,
// rather than an empty string — this type is public and an empty path would be
// an invalid cookie.
impl Default for PortableCookie {
    fn default() -> Self {
        Self {
            domain: String::new(),
            name: String::new(),
            value: String::new(),
            path: default_path(),
            expires: None,
            secure: false,
            http_only: false,
            same_site: None,
            top_frame_site_key: String::new(),
            has_cross_site_ancestor: None,
            source_scheme: None,
            source_port: None,
        }
    }
}

/// A decrypted saved password (Chromium `Login Data` → `logins`), carried in a
/// snapshot so it can be re-sealed with the destination machine's os_crypt key
/// on restore. The raw DB travels with the snapshot; only the `password_value`
/// column is rekeyed in place, located by the row's stable SQLite `rowid` (the
/// file travels unchanged, so rowids match between pack and unpack). The value
/// is the raw decrypted bytes — not a `String`, so an arbitrary-byte password
/// survives the round-trip intact.
#[derive(Clone, Serialize, Deserialize)]
pub struct PortableLogin {
    pub rowid: i64,
    pub password_value: Vec<u8>,
}

// Hand-written so a decrypted password never lands in a log line.
impl std::fmt::Debug for PortableLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableLogin")
            .field("rowid", &self.rowid)
            .field(
                "password_value",
                &format_args!("<{} bytes redacted>", self.password_value.len()),
            )
            .finish()
    }
}

/// A decrypted `Web Data` secret (a credit-card number, CVC, or IBAN), carried
/// in a snapshot so it can be re-sealed with the destination machine's os_crypt
/// key on restore. `table` + `key` (the row's `guid`) locate the exact row to
/// rewrite; `value` is the raw decrypted bytes.
#[derive(Clone, Serialize, Deserialize)]
pub struct PortableSecret {
    pub table: String,
    pub key: String,
    pub value: Vec<u8>,
}

// Hand-written so a decrypted card number / CVC never lands in a log line.
impl std::fmt::Debug for PortableSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableSecret")
            .field("table", &self.table)
            .field("key", &self.key)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .finish()
    }
}

/// What `PortableOsCrypt::version` says of the layout of this struct.
pub const OS_CRYPT_KEY_VERSION: u32 = 1;

/// `PortableOsCrypt::os` of a key a Windows profile wrote: 32 bytes, AES-256-GCM.
pub const OS_CRYPT_OS_WINDOWS: &str = "windows";

/// The profile's raw os_crypt key, carried so that data Chromium sealed with it and that no
/// snapshot step re-keys (extension cookies, sign-in tokens, a column a later engine adds)
/// still opens after a restore. The restore wraps it again with the destination user's own
/// machine key. It only ever lives inside the sealed backup payload and in memory: the
/// archive's `Local State` is never copied, the key is wiped on drop and never printed.
/// A restore that does not know the `version` or the `os` ignores it and re-keys as before.
#[derive(Clone, Serialize, Deserialize)]
pub struct PortableOsCrypt {
    pub version: u32,
    pub os: String,
    pub key: Vec<u8>,
}

impl PortableOsCrypt {
    /// A Windows key, in the layout `OS_CRYPT_KEY_VERSION` names.
    pub fn windows(key: Vec<u8>) -> Self {
        Self {
            version: OS_CRYPT_KEY_VERSION,
            os: OS_CRYPT_OS_WINDOWS.to_string(),
            key,
        }
    }
}

impl Drop for PortableOsCrypt {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

// Hand-written so the key never lands in a log line.
impl std::fmt::Debug for PortableOsCrypt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableOsCrypt")
            .field("version", &self.version)
            .field("os", &self.os)
            .field("key", &format_args!("<{} bytes redacted>", self.key.len()))
            .finish()
    }
}

/// The plaintext, portable slice of a profile's state embedded in a snapshot
/// (everything that is machine-bound-encrypted on disk).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortableState {
    #[serde(default)]
    pub cookies: Vec<PortableCookie>,
    #[serde(default)]
    pub logins: Vec<PortableLogin>,
    /// `Web Data` os_crypt secrets, re-sealed in place on restore (the raw DB
    /// travels with the snapshot; only its encrypted columns need rekeying).
    #[serde(default)]
    pub web_secrets: Vec<PortableSecret>,
    /// The os_crypt key, only in a backup that asked for it (`pack_with_os_crypt_key`) and
    /// only from a platform whose key is per profile. Absent in every older snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_crypt: Option<PortableOsCrypt>,
    /// What the launcher knows about the profile (fingerprint, proxy with its login), only in
    /// a backup that was given it. It lives here and not in a file of its own, so that no
    /// version of the launcher, older ones included, unpacks it to disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<Record>,
}

/// JSON the launcher wrote. Not for a log line: it holds a proxy login.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Record(pub String);

impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{} bytes redacted>", self.0.len())
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Filename of the portable state blob inside a snapshot archive.
pub const PORTABLE_FILE: &str = "shardx-portable.json";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_written_before_the_key_travelled_still_reads_and_stays_that_way() {
        let old: PortableState =
            serde_json::from_str(r#"{"cookies":[],"logins":[],"web_secrets":[]}"#).unwrap();
        assert!(old.os_crypt.is_none());
        // No key, no field: such a snapshot is byte-for-byte what an older build writes.
        assert!(!serde_json::to_string(&old).unwrap().contains("os_crypt"));
    }

    #[test]
    fn the_key_round_trips_and_never_reaches_a_log_line() {
        let state = PortableState {
            os_crypt: Some(PortableOsCrypt::windows(vec![0xAB; 32])),
            record: Some(Record("proxy-password".into())),
            ..Default::default()
        };
        let back: PortableState =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        let key = back.os_crypt.as_ref().unwrap();
        assert_eq!(
            (key.version, key.os.as_str(), key.key.len()),
            (1, "windows", 32)
        );
        assert_eq!(key.key, vec![0xAB; 32]);
        let shown = format!("{state:?} {key:?}");
        assert!(!shown.contains("proxy-password"), "{shown}");
        assert!(shown.contains("redacted"), "{shown}");
        assert!(!shown.contains("171"), "the key leaked: {shown}");
    }
}
