//! Local profile backup files: pack a profile, seal it, write one file.
//!
//! This is the glue the v0.2.x library was missing. `snapshot::pack` turns a
//! user-data dir into portable bytes and `backup::seal` encrypts them, but
//! nothing joined the two or decided what lands on disk. This module owns that
//! file format and the passphrase-derived key custody around it.
//!
//! The file is self-contained: salt, then the sealed container. Everything
//! needed to open it with the passphrase travels with it, because a backup that
//! depends on state left behind on the machine that wrote it is not a backup.
//!
//! Restore never writes into the live profile directly. `backup::open` streams
//! authenticated frames as it decrypts and can only detect a truncated
//! container when it reaches the signed head at the very end, so a partial
//! restore can reach the output before the error surfaces. Everything is
//! therefore recovered into memory and verified before `snapshot::unpack`
//! touches the profile.

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::backup::{self, BackupParams, BackupSecrets};
use crate::envelope::IntentIds;
use crate::keys::{root_key_id, signing_key_id, DEK_LEN, STREAM_NONCE_PREFIX_LEN, WRAP_NONCE_LEN};
use crate::passphrase::{derive_backup_fkek, BACKUP_SALT_LEN};
use crate::portable::Record;
use crate::signing::Ed25519SigningKey as SigningKey;
use crate::snapshot;

/// File magic. Distinct from the inner container's magic so a truncated or
/// mis-typed file is diagnosed as "not a ShardX backup" rather than as a
/// corrupt container.
const FILE_MAGIC: &[u8; 8] = b"SHXBAK01";

/// What a completed backup produced, for the UI to show and the user to record.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BackupFileInfo {
    /// Total bytes written to disk.
    pub file_bytes: u64,
    /// SHA-256 of the file, hex. This is the digest an operator records.
    pub sha256: String,
    /// Plaintext size before sealing, for a rough progress/space estimate.
    pub plaintext_bytes: u64,
}

/// Random bytes from the OS CSPRNG.
fn os_random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom04::fill(&mut out).map_err(|e| anyhow!("OS CSPRNG unavailable: {e}"))?;
    Ok(out)
}

/// Derive the deterministic identity fields for a local backup.
///
/// A local backup has no tenant, fleet or lease. Rather than invent fake ids, every id is derived from the profile id so the
/// binding is stable and reproducible: reading the same profile twice produces
/// the same intent ids, and two different profiles never collide.
fn local_id(profile_id: &str, label: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"shardx-local-backup/");
    h.update(label.as_bytes());
    h.update(b"/");
    h.update(profile_id.as_bytes());
    let full: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Pack `udd`, seal it under a key derived from `passphrase`, and write the
/// backup to `dest`.
///
/// The file is written to a temporary sibling and renamed into place, so an
/// interrupted backup cannot leave a truncated file where a valid one used to
/// be.
pub fn create(
    profile_id: &str,
    udd: &Path,
    dest: &Path,
    passphrase: &str,
    record: Option<&str>,
) -> Result<BackupFileInfo> {
    let sealed = seal_profile(profile_id, udd, passphrase, record)?;
    write_atomic(dest, &sealed.bytes)
        .with_context(|| format!("write backup to {}", dest.display()))?;
    Ok(sealed.info)
}

/// A sealed profile container held in memory.
pub struct SealedProfile {
    pub bytes: Vec<u8>,
    pub info: BackupFileInfo,
}

/// Pack and seal `udd` under a key derived from `passphrase`, returning the
/// container rather than writing it. `record` is the launcher's own JSON about the profile.
pub fn seal_profile(
    profile_id: &str,
    udd: &Path,
    passphrase: &str,
    record: Option<&str>,
) -> Result<SealedProfile> {
    let salt: [u8; BACKUP_SALT_LEN] = os_random()?;
    let fkek = derive_backup_fkek(passphrase, &salt).map_err(|e| anyhow!("{e}"))?;
    seal_with_fkek(profile_id, udd, &fkek, salt, record)
}

fn seal_with_fkek(
    profile_id: &str,
    udd: &Path,
    fkek: &[u8; 32],
    salt: [u8; BACKUP_SALT_LEN],
    record: Option<&str>,
) -> Result<SealedProfile> {
    let plaintext = zeroize::Zeroizing::new(
        snapshot::pack_with_os_crypt_key(udd, record).context("pack profile for backup")?,
    );
    // A copy of the passphrase-derived key must not outlive this call.
    let fkek = zeroize::Zeroizing::new(*fkek);

    // Per-backup secrets, all from the OS CSPRNG. None of these are reused
    // across backups, so a repeated passphrase never repeats a keystream.
    let dek: [u8; DEK_LEN] = os_random()?;
    let wrap_nonce: [u8; WRAP_NONCE_LEN] = os_random()?;
    let stream_nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN] = os_random()?;
    let envelope_context_nonce: [u8; 16] = os_random()?;
    let signer = SigningKey::from_bytes(&os_random::<32>()?);

    let vk = signer.verifying_key().to_bytes();
    let params = BackupParams {
        ids: IntentIds {
            snapshot_id: local_id(profile_id, "snapshot"),
            tenant_id: local_id(profile_id, "tenant"),
            fleet_id: local_id(profile_id, "fleet"),
            profile_id: local_id(profile_id, "profile"),
            lease_id: local_id(profile_id, "lease"),
            manifest_replay_id: local_id(profile_id, "manifest-replay"),
            server_instance_id: local_id(profile_id, "server"),
            fkek_key_id: root_key_id(&fkek),
            intended_signer_signing_key_id: signing_key_id(&vk),
        },
        key_generation: 1,
        // A local backup is standalone: no prior version to chain from, so this
        // is always a genesis snapshot.
        target_version: 1,
        base_version: 0,
        fencing_token: 1,
        restore_epoch: 1,
        created_at_ms: now_ms(),
        envelope_context_nonce: &envelope_context_nonce,
        previous_signed_head_hash: None,
    };
    let secrets = BackupSecrets {
        fkek: &fkek,
        dek: &dek,
        wrap_nonce: &wrap_nonce,
        stream_nonce_prefix: &stream_nonce_prefix,
    };

    let mut sealed = Vec::new();
    backup::seal(&mut &plaintext[..], &mut sealed, &params, &secrets, &signer)
        .map_err(|e| anyhow!("seal backup: {e}"))?;

    // The verifying key travels with the file: a local backup has no directory
    // to look a signer up in, and `open` must be given the expected key id.
    let mut file = Vec::with_capacity(FILE_MAGIC.len() + BACKUP_SALT_LEN + 32 + sealed.len());
    file.extend_from_slice(FILE_MAGIC);
    file.extend_from_slice(&salt);
    file.extend_from_slice(&vk);
    file.extend_from_slice(&sealed);

    Ok(SealedProfile {
        info: BackupFileInfo {
            file_bytes: file.len() as u64,
            sha256: hex(&Sha256::digest(&file)),
            plaintext_bytes: plaintext.len() as u64,
        },
        bytes: file,
    })
}

/// What came out of a backup.
#[derive(Debug)]
pub struct Restored {
    pub plaintext_bytes: u64,
    /// What [`create`] was given, None in a backup made before it was carried.
    pub record: Option<Record>,
}

/// Open `src` with `passphrase` and restore it over `udd`.
///
/// The whole plaintext is recovered and authenticated in memory before
/// `snapshot::unpack` runs, so a truncated or tampered file cannot leave a
/// half-written profile behind.
pub fn restore(src: &Path, udd: &Path, passphrase: &str) -> Result<Restored> {
    let bytes = fs::read(src).with_context(|| format!("read backup {}", src.display()))?;
    open_profile(&bytes, udd, passphrase)
}

/// Open an in-memory container and restore it over `udd`.
pub fn open_profile(bytes: &[u8], udd: &Path, passphrase: &str) -> Result<Restored> {
    let (salt, vk, body) = split_container(bytes)?;
    let fkek = derive_backup_fkek(passphrase, &salt).map_err(|e| anyhow!("{e}"))?;

    // Recover into memory. See the module note: `open` can emit plaintext
    // before it detects truncation, so nothing may touch the profile until
    // this returns Ok.
    // The body is never smaller than the plaintext it seals, so sizing to it avoids
    // reallocation copies that would leave unwiped plaintext on the heap.
    let mut plaintext = zeroize::Zeroizing::new(Vec::with_capacity(body.len()));
    backup::open(
        &mut Cursor::new(body),
        &mut *plaintext,
        &fkek,
        &signing_key_id(&vk),
    )
    .map_err(|e| {
        anyhow!("could not open backup — wrong passphrase, or the file is damaged: {e}")
    })?;

    let state = snapshot::unpack_with_os_crypt_key(&plaintext, udd)
        .context("restore profile from backup")?;
    Ok(Restored {
        plaintext_bytes: plaintext.len() as u64,
        record: state.record,
    })
}

/// Split a container into its salt, signer key and sealed body, checking the
/// magic first so the wrong kind of file is named as such.
fn split_container(bytes: &[u8]) -> Result<([u8; BACKUP_SALT_LEN], [u8; 32], &[u8])> {
    let header_len = FILE_MAGIC.len() + BACKUP_SALT_LEN + 32;
    if bytes.len() < header_len {
        bail!("not a ShardX backup file: too short");
    }
    if &bytes[..FILE_MAGIC.len()] != FILE_MAGIC {
        bail!("not a ShardX backup file: bad magic");
    }

    let mut salt = [0u8; BACKUP_SALT_LEN];
    salt.copy_from_slice(&bytes[FILE_MAGIC.len()..FILE_MAGIC.len() + BACKUP_SALT_LEN]);
    let mut vk = [0u8; 32];
    vk.copy_from_slice(&bytes[FILE_MAGIC.len() + BACKUP_SALT_LEN..header_len]);
    Ok((salt, vk, &bytes[header_len..]))
}

/// Inspect a backup file without a passphrase.
///
/// Only reads what is stored in the clear (magic and sizes) so the UI can
/// reject an obviously wrong file before prompting for a passphrase.
pub fn inspect(src: &Path) -> Result<BackupFileInfo> {
    let bytes = fs::read(src).with_context(|| format!("read backup {}", src.display()))?;
    let header_len = FILE_MAGIC.len() + BACKUP_SALT_LEN + 32;
    if bytes.len() < header_len || &bytes[..FILE_MAGIC.len()] != FILE_MAGIC {
        bail!("not a ShardX backup file");
    }
    Ok(BackupFileInfo {
        file_bytes: bytes.len() as u64,
        sha256: hex(&Sha256::digest(&bytes)),
        // Unknown without the passphrase; the plaintext length is authenticated
        // inside the sealed container, not exposed in the clear.
        plaintext_bytes: 0,
    })
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("shxbak.part");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    // Windows rename fails if the destination exists.
    if dest.exists() {
        fs::remove_file(dest)?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Write a tiny profile directory to seal.
    fn sample_profile(dir: &Path) {
        fs::create_dir_all(dir.join("Default")).expect("mkdir");
        fs::write(dir.join("Default").join("Preferences"), b"{\"k\":1}").expect("write");
    }

    /// A backup carries the profile's os_crypt key inside the sealed payload only, and the
    /// restore wraps it for this user: raw data the profile sealed opens, and no byte of the
    /// key sits in the backup file or in the restored tree.
    #[cfg(target_os = "windows")]
    #[test]
    fn a_backup_carries_the_os_crypt_key_only_inside_the_seal() {
        use crate::oscrypt::LocalCrypt;
        let tmp = std::env::temp_dir().join(format!("shx-backup-key-{}", std::process::id()));
        let (src, dst) = (tmp.join("src"), tmp.join("dst"));
        let _ = fs::remove_dir_all(&tmp);
        sample_profile(&src);
        let crypt = LocalCrypt::open(&src).expect("source key");
        let key = crypt.portable_key().expect("a Windows key").key.clone();
        let raw = crypt.encrypt_secret(b"raw-sign-in-token");
        fs::write(src.join("Default").join("raw.bin"), &raw).expect("write raw");
        fs::create_dir_all(&dst).expect("mkdir");
        LocalCrypt::open(&dst).expect("a key of the destination's own");

        let sealed = seal_profile("p1", &src, "correct horse", None).expect("seal");
        // The key sits in the payload as JSON digits, so look for that form too, and prove the
        // file is sealed rather than a bare snapshot.
        let as_json = serde_json::to_vec(&key).unwrap();
        for form in [key.as_slice(), as_json.as_slice()] {
            assert!(
                !sealed.bytes.windows(form.len()).any(|w| w == form),
                "the key must not be readable in the file"
            );
        }
        assert!(
            snapshot::unpack(&sealed.bytes, &tmp.join("probe")).is_err(),
            "the file is not a bare snapshot"
        );
        open_profile(&sealed.bytes, &dst, "correct horse").expect("open");
        assert!(
            !dst.join("shardx-portable.json").exists(),
            "the portable state is never written to the profile"
        );

        let restored = LocalCrypt::open(&dst).expect("restored key");
        assert_eq!(restored.portable_key().unwrap().key, key);
        assert_eq!(
            restored.decrypt_secret(&raw).as_deref(),
            Some(&b"raw-sign-in-token"[..])
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A backup opens with its passphrase and with no other.
    #[test]
    fn a_backup_round_trips_under_its_passphrase_only() {
        let tmp = std::env::temp_dir().join(format!("shx-backup-rt-{}", std::process::id()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        let _ = fs::remove_dir_all(&tmp);
        sample_profile(&src);

        let sealed = seal_profile("p1", &src, "correct horse", None).expect("seal");
        assert!(open_profile(&sealed.bytes, &dst, "wrong horse").is_err());
        assert!(!dst.exists(), "a refused backup restores nothing");
        open_profile(&sealed.bytes, &dst, "correct horse").expect("open");

        let restored = fs::read(dst.join("Default").join("Preferences")).expect("read");
        assert_eq!(restored, b"{\"k\":1}", "restored profile must match");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// The record holds a proxy login: it comes back in memory and never as a file, since an
    /// older launcher would leave that lying in the profile folder.
    #[test]
    fn a_backup_carries_the_profile_record() {
        let tmp = std::env::temp_dir().join(format!("shx-backup-rec-{}", std::process::id()));
        let (src, dst) = (tmp.join("src"), tmp.join("dst"));
        sample_profile(&src);
        let sealed = seal_profile("p1", &src, "correct horse", Some("{\"a\":1}")).expect("seal");
        assert!(!sealed.bytes.windows(7).any(|w| w == b"{\"a\":1}"));
        let out = open_profile(&sealed.bytes, &dst, "correct horse").expect("open");
        assert_eq!(out.record, Some(Record("{\"a\":1}".into())));
        let mut names: Vec<_> = fs::read_dir(&dst)
            .expect("list")
            .map(|e| e.expect("entry").file_name())
            .filter(|n| n != "Local State")
            .collect();
        names.sort();
        assert_eq!(names, ["Default"], "nothing but the browser's own files");

        let bare = seal_profile("p1", &src, "correct horse", None).expect("seal");
        let out = open_profile(&bare.bytes, &dst, "correct horse").expect("open");
        assert!(out.record.is_none());
        let _ = fs::remove_dir_all(&tmp);
    }
}
