//! Two-factor codes (TOTP, RFC 6238) kept per profile.
//!
//! The secrets live in a file of their own, never in the profile record: a
//! record is exported, cloned, backed up and answered by the API, and none of
//! those may carry a second factor. On Windows each one is sealed for the
//! current Windows user.

use crate::{errcode, store};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Account {
    /// Base32, as the site showed it.
    secret: String,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Code {
    pub code: String,
    pub period: u64,
    /// Milliseconds this code still has.
    pub left_ms: u64,
    pub label: String,
}

type Sealed = BTreeMap<String, String>;

fn lock() -> MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    L.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn load() -> Result<Sealed> {
    store::read_json_or_default(&store::two_factor_path()?)
}

fn save(all: &Sealed) -> Result<()> {
    let path = store::two_factor_path()?;
    crate::profile::atomic_write(&path, serde_json::to_string_pretty(all)?.as_bytes())
}

#[cfg(windows)]
pub(crate) fn seal(plain: &[u8]) -> Result<String> {
    let blob = crate::dpapi::protect(plain)
        .ok_or_else(|| anyhow!(errcode::code("twoFactor.cannotSeal")))?;
    Ok(STANDARD.encode(blob))
}

#[cfg(windows)]
pub(crate) fn unseal(blob: &[u8]) -> Option<Vec<u8>> {
    crate::dpapi::unprotect(blob)
}

// shortcut: only encoded on Linux, as the proxy logins beside it are; seal it
// with the desktop keyring when those are.
#[cfg(not(windows))]
pub(crate) fn seal(plain: &[u8]) -> Result<String> {
    Ok(STANDARD.encode(plain))
}

#[cfg(not(windows))]
pub(crate) fn unseal(blob: &[u8]) -> Option<Vec<u8>> {
    Some(blob.to_vec())
}

fn base32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.trim_end_matches('=').bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The secret a site shows beside its QR code, or the QR code's own
/// `otpauth://totp/...` address.
fn parse(input: &str) -> Result<Account> {
    let bad = || anyhow!(errcode::code("twoFactor.badSecret"));
    let mut account = Account {
        secret: input.trim().to_string(),
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
        label: String::new(),
    };
    if account.secret.to_ascii_lowercase().starts_with("otpauth:") {
        let url = url::Url::parse(&account.secret).map_err(|_| bad())?;
        // hotp counts presses, which nothing here keeps.
        if !url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("totp"))
        {
            return Err(bad());
        }
        let path = url.path().trim_start_matches('/').replace('+', "%2B");
        account.label = url::form_urlencoded::parse(format!("l={path}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        account.secret.clear();
        for (key, value) in url.query_pairs() {
            match key.to_ascii_lowercase().as_str() {
                "secret" => account.secret = value.into_owned(),
                "digits" => account.digits = value.parse().map_err(|_| bad())?,
                "period" => account.period = value.parse().map_err(|_| bad())?,
                "algorithm" => {
                    account.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(bad()),
                    }
                }
                _ => {}
            }
        }
    }
    account.secret = account
        .secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if base32(&account.secret).is_none()
        || !(6..=8).contains(&account.digits)
        || !(10..=300).contains(&account.period)
    {
        return Err(bad());
    }
    Ok(account)
}

/// Whether `input` is a secret [`set`] would keep, and long enough to be one:
/// "none" or "new" in a table is base32 as well.
pub fn is_secret(input: &str) -> bool {
    parse(input).is_ok_and(|account| account.secret.trim_end_matches('=').len() >= 16)
}

fn code_at(account: &Account, unix_ms: u64) -> Result<Code> {
    fn digest<M: Mac + hmac::digest::KeyInit>(key: &[u8], counter: u64) -> Result<Vec<u8>> {
        let mut mac = <M as Mac>::new_from_slice(key).map_err(|e| anyhow!("{e}"))?;
        mac.update(&counter.to_be_bytes());
        Ok(mac.finalize().into_bytes().to_vec())
    }
    let key =
        base32(&account.secret).ok_or_else(|| anyhow!(errcode::code("twoFactor.badSecret")))?;
    let period_ms = account.period * 1000;
    let counter = unix_ms / period_ms;
    let hash = match account.algorithm {
        Algorithm::Sha1 => digest::<Hmac<sha1::Sha1>>(&key, counter)?,
        Algorithm::Sha256 => digest::<Hmac<sha2::Sha256>>(&key, counter)?,
        Algorithm::Sha512 => digest::<Hmac<sha2::Sha512>>(&key, counter)?,
    };
    let at = usize::from(hash[hash.len() - 1] & 0x0f);
    let number = u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]]);
    Ok(Code {
        code: format!(
            "{:0width$}",
            number % 10u32.pow(account.digits),
            width = account.digits as usize
        ),
        period: account.period,
        left_ms: period_ms - unix_ms % period_ms,
        label: account.label.clone(),
    })
}

/// Profiles that have a secret.
pub fn profiles() -> Result<Vec<String>> {
    Ok(load()?.into_keys().collect())
}

/// Keep `input` as the second factor of `profile_id`; answers its first code.
pub fn set(profile_id: &str, input: &str) -> Result<Code> {
    let account = parse(input)?;
    if !crate::profile::path_for(profile_id)?.exists() {
        return Err(anyhow!(errcode::code("twoFactor.noProfile")));
    }
    let sealed = seal(&serde_json::to_vec(&account)?)?;
    {
        let _lock = lock();
        let mut all = load()?;
        all.insert(profile_id.to_string(), sealed);
        save(&all)?;
    }
    code(profile_id)
}

/// The code of `profile_id` right now.
pub fn code(profile_id: &str) -> Result<Code> {
    let sealed = load()?
        .remove(profile_id)
        .ok_or_else(|| anyhow!(errcode::code("twoFactor.notSet")))?;
    let account: Account = STANDARD
        .decode(sealed)
        .ok()
        .and_then(|blob| unseal(&blob))
        .and_then(|plain| serde_json::from_slice(&plain).ok())
        .ok_or_else(|| anyhow!(errcode::code("twoFactor.cannotRead")))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    code_at(&account, now.as_millis() as u64)
}

pub fn remove(profile_id: &str) -> Result<()> {
    let _lock = lock();
    let mut all = load()?;
    if all.remove(profile_id).is_some() {
        save(&all)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B.
    #[test]
    fn codes_match_the_standard() {
        let secret = |bytes: &str| {
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            let bits: String = bytes.bytes().map(|b| format!("{b:08b}")).collect();
            bits.as_bytes()
                .chunks(5)
                .map(|c| {
                    let five = format!("{:0<5}", std::str::from_utf8(c).unwrap());
                    alphabet[usize::from_str_radix(&five, 2).unwrap()] as char
                })
                .collect::<String>()
        };
        let digits = "1234567890";
        for (algorithm, len, at_59, at_2005) in [
            ("SHA1", 20, "94287082", "07081804"),
            ("SHA256", 32, "46119246", "68084774"),
            ("SHA512", 64, "90693936", "25091201"),
        ] {
            let key: String = digits.chars().cycle().take(len).collect();
            let account = parse(&format!(
                "otpauth://totp/x?secret={}&algorithm={algorithm}&digits=8",
                secret(&key)
            ))
            .unwrap();
            assert_eq!(code_at(&account, 59_000).unwrap().code, at_59);
            assert_eq!(code_at(&account, 1_111_111_109_000).unwrap().code, at_2005);
        }
    }

    #[test]
    fn a_secret_is_read_the_way_sites_show_it() {
        let plain = parse("jbsw y3dp-ehpk 3pxp").unwrap();
        assert_eq!(plain.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!((plain.digits, plain.period), (6, 30));
        let qr =
            parse("otpauth://totp/ACME%20Co:a+b@x.io?secret=JBSWY3DPEHPK3PXP&period=60").unwrap();
        assert_eq!((qr.label.as_str(), qr.period), ("ACME Co:a+b@x.io", 60));
        for bad in [
            "",
            "not a secret!",
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_secret_is_stored_sealed_and_goes_with_its_profile() {
        let _lock = store::config_root_test_lock().lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        store::set_config_root(Some(temp.path().join("config")));
        store::set_data_root(Some(temp.path().join("data")));
        let id = "two-factor-test";
        assert!(set(id, "JBSWY3DPEHPK3PXP").is_err(), "no such profile");
        std::fs::write(crate::profile::path_for(id).unwrap(), "{}").unwrap();
        assert_eq!(set(id, "JBSWY3DPEHPK3PXP").unwrap().code.len(), 6);
        assert_eq!(profiles().unwrap(), [id]);
        let file = std::fs::read_to_string(store::two_factor_path().unwrap()).unwrap();
        assert!(!file.contains("JBSWY3DPEHPK3PXP"));
        crate::profile::delete(id).unwrap();
        assert!(profiles().unwrap().is_empty());
        store::set_data_root(None);
        store::set_config_root(None);
    }
}
