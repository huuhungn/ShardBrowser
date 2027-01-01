// Download the MCP server from the matching custom fork release into a user-chosen
// folder. The app does NOT run or manage it: the user registers it with their
// MCP client themselves (see mcp/README.md).
//
// The bundle ships pre-packed: the shardx-mcp server for Windows and Linux,
// package.json (its version), README.md and THIRD_PARTY_NOTICES. It needs no
// Node.js; a folder upgraded from v2.13 keeps its old index.js, node_modules and
// package-lock.json. The launcher no longer reads them, and never deletes them:
// the folder may be the user's own checkout.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Public release asset for this exact Launcher version. The browser runtime
/// remains on its upstream CDN; only the MCP helper bundle follows the fork.
/// Pinning the tag prevents an older Launcher from downloading a future MCP
/// bundle that may require a newer Automation API.
const MCP_ARCHIVE_URL: &str = concat!(
    "https://github.com/huuhungn/ShardBrowser/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/ShardX-MCP.tar.gz"
);

/// The release's checksum manifest, which lists ShardX-MCP.tar.gz.
const MCP_SUMS_URL: &str = concat!(
    "https://github.com/huuhungn/ShardBrowser/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/SHA256SUMS.txt"
);
const MCP_ARCHIVE_NAME: &str = "ShardX-MCP.tar.gz";

/// The MCP server clients run.
pub const SERVER_BINARY: &str = if cfg!(windows) {
    "shardx-mcp.exe"
} else {
    "shardx-mcp"
};

/// Top-level directory inside the tarball that wraps the actual files.
const MCP_TOP_DIR: &str = "ShardX-MCP";

fn download_destination(dir: &Path) -> PathBuf {
    // The picker text says "choose a folder" while the status box shows the
    // actual `mcp` folder. If the user repairs by selecting that shown folder,
    // update it in place instead of creating `mcp/mcp`.
    if is_mcp_dir(dir) || dir.file_name().is_some_and(|name| name == "mcp") {
        dir.to_path_buf()
    } else {
        dir.join("mcp")
    }
}

/// Download the MCP server into `<dir>/mcp` and return that path.
///
/// If `<dir>` already is the MCP folder, repair/update it in place; files it
/// replaces are saved first (see `extract_archive`).
pub async fn download_mcp(dir: &Path) -> Result<Downloaded> {
    let dest = download_destination(dir);
    let client = crate::net::client_builder()?.build()?;
    let bytes = client
        .get(MCP_ARCHIVE_URL)
        .send()
        .await
        .context(crate::errcode::code("mcp.cannotDownloadArchive"))?
        .error_for_status()
        .context(crate::errcode::code("mcp.archiveRequestRefused"))?
        .bytes()
        .await
        .context(crate::errcode::code("mcp.cannotReadArchive"))?;
    // The archive carries an executable: refuse it unless it matches the release manifest.
    let sums = client
        .get(MCP_SUMS_URL)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .context(crate::errcode::code("mcp.archiveChecksumMissing"))?
        .text()
        .await
        .context(crate::errcode::code("mcp.archiveChecksumMissing"))?;
    verify_archive_checksum(&bytes, &sums)?;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let backup = extract_archive(&bytes, &dest, &dest.join(format!(".shardx-backup-{stamp}")))?;
    Ok(Downloaded { path: dest, backup })
}

/// Where the server landed, and where the files it replaced were saved.
pub struct Downloaded {
    pub path: PathBuf,
    /// Set when at least one locally edited file was replaced.
    pub backup: Option<PathBuf>,
}

/// SHA-256 of every file the last download wrote, keyed by relative path, so a
/// later update can tell a file the operator edited from one it merely ships.
const MANIFEST: &str = ".shardx-manifest.json";

fn sha256_hex(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One release file: its path under the MCP folder, its bytes and its unix mode.
type ReleaseFile = (PathBuf, Vec<u8>, Option<u32>);

/// The release's files under `ShardX-MCP/`, with their unix mode. Entries that
/// would land outside `dest`, links and other special entries are dropped.
fn archive_files(bytes: &[u8]) -> Result<Vec<ReleaseFile>> {
    use std::io::Read;

    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut files = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        // Strip the single top-level wrapper dir ("ShardX-MCP/").
        let rel: PathBuf = path
            .strip_prefix(MCP_TOP_DIR)
            .unwrap_or(&path)
            .to_path_buf();
        // The archive carries an executable: nothing may land outside dest/ or as a link.
        if !entry.header().entry_type().is_file()
            || rel.as_os_str().is_empty()
            || !rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            continue;
        }
        let mode = entry.header().mode().ok();
        let mut body = Vec::new();
        entry.read_to_end(&mut body)?;
        files.push((rel, body, mode));
    }
    Ok(files)
}

/// Unpack the release archive into `dest`, which may be the operator's own
/// checkout. A file there that the operator changed (its hash differs from the
/// one this launcher wrote last time, or, with no record, from the release) is
/// first copied under `backup_dir`. The server binaries are never edited by hand
/// and are not copied. Every copy is made before the first write, so a failure
/// part-way still names the backup. Returns the backup folder when used.
fn extract_archive(bytes: &[u8], dest: &Path, backup_dir: &Path) -> Result<Option<PathBuf>> {
    let mut files = archive_files(bytes)?;
    if files.is_empty() {
        anyhow::bail!(crate::errcode::code("mcp.archiveEmpty"));
    }
    // It names the installed version, so it is written once the rest is there.
    files.sort_by_key(|(rel, ..)| rel == Path::new("package.json"));
    std::fs::create_dir_all(dest)?;
    let written: std::collections::HashMap<String, String> =
        std::fs::read_to_string(dest.join(MANIFEST))
            .ok()
            .and_then(|body| serde_json::from_str(&body).ok())
            .unwrap_or_default();
    let key = |rel: &Path| rel.to_string_lossy().replace('\\', "/");

    // Pass 1: save what the operator would lose.
    let mut backup: Option<PathBuf> = None;
    for (rel, body, _) in &files {
        let out = dest.join(rel);
        if rel == Path::new("shardx-mcp.exe") || rel == Path::new("shardx-mcp") {
            continue;
        }
        let Ok(current) = std::fs::read(&out) else {
            continue;
        };
        // Nothing to lose when the file already holds the release's content
        // (a retry after a failed update, or a checkout pulled to this version).
        let edited = current != *body
            && written
                .get(&key(rel))
                .is_none_or(|hash| *hash != sha256_hex(&current));
        if !edited {
            continue;
        }
        let dir = match &backup {
            Some(dir) => dir.clone(),
            None => {
                let dir = unused_dir(backup_dir);
                backup = Some(dir.clone());
                dir
            }
        };
        let saved = dir.join(rel);
        if let Some(parent) = saved.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&out, &saved)?;
    }

    // Pass 2: write the release, then record what was written.
    let write_all = || -> Result<()> {
        let mut manifest = std::collections::BTreeMap::new();
        for (rel, body, mode) in &files {
            let out = dest.join(rel);
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            write_release_file(&out, rel, body, *mode)?;
            manifest.insert(key(rel), sha256_hex(body));
        }
        std::fs::write(
            dest.join(MANIFEST),
            serde_json::to_string_pretty(&manifest)?,
        )?;
        Ok(())
    };
    if let Err(err) = write_all() {
        // The copies already exist: say where, with the real cause.
        if let Some(dir) = &backup {
            anyhow::bail!(crate::errcode::code_with(
                "mcp.updateFailedBackupSaved",
                &[
                    ("backup", &dir.display().to_string()),
                    ("error", &format!("{err:#}"))
                ],
            ));
        }
        return Err(err);
    }
    Ok(backup)
}

/// `base`, or `base-1`, `base-2`… when a folder of that name already exists.
fn unused_dir(base: &Path) -> PathBuf {
    let mut dir = base.to_path_buf();
    let mut n = 1;
    while dir.exists() {
        dir = PathBuf::from(format!("{}-{n}", base.display()));
        n += 1;
    }
    dir
}

/// Move the running server to a free name. One that an older client still runs
/// keeps its name; all others are cleared away. None when it cannot be moved.
fn move_aside(server: &Path) -> Option<PathBuf> {
    let mut moved = None;
    for n in 0..100 {
        let aside = match n {
            0 => server.with_extension("old"),
            n => server.with_extension(format!("old-{n}")),
        };
        let _ = std::fs::remove_file(&aside);
        if moved.is_none() && std::fs::rename(server, &aside).is_ok() {
            moved = Some(aside);
        }
    }
    moved
}

/// Replace `out` with `body`, written beside it first, so a full disk costs
/// nothing and a link in the checkout is replaced rather than written through.
/// Windows will not replace a running shardx-mcp.exe but lets it be renamed
/// aside; it is put back if the new one cannot take its place.
fn write_release_file(out: &Path, rel: &Path, body: &[u8], mode: Option<u32>) -> Result<()> {
    let mut fresh = out.as_os_str().to_owned();
    fresh.push(".shardx-new");
    let fresh = PathBuf::from(fresh);
    let _ = std::fs::remove_file(&fresh);
    let write = || -> std::io::Result<()> {
        std::fs::write(&fresh, body)?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            // Plain permission bits only, as tar's own unpack does.
            std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(mode & 0o777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        let server = cfg!(windows) && rel == Path::new(SERVER_BINARY) && out.is_file();
        let aside = if server { move_aside(out) } else { None };
        std::fs::rename(&fresh, out).inspect_err(|_| {
            if let Some(aside) = aside {
                let _ = std::fs::rename(aside, out);
            }
        })
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&fresh);
    })?;
    Ok(())
}

/// A downloaded MCP folder: the `shardx-mcp` package.json beside this platform's server binary.
pub fn is_mcp_dir(dir: &Path) -> bool {
    dir.join(SERVER_BINARY).is_file()
        && std::fs::read_to_string(dir.join("package.json"))
            .ok()
            .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
            .is_some_and(|package| package["name"] == "shardx-mcp")
}

/// The version of the MCP server in `dir`, read from its `package.json`.
///
/// The server binary has no `--version` flag and only reports its version in
/// the MCP `initialize` reply, which is compiled in from this same
/// `mcp/package.json` (`rust/app/src/main.rs`) and shipped beside it by the
/// release staging script. So the file answers what the binary would, without
/// launching an unknown executable from a user-chosen folder.
pub fn package_version(dir: &Path) -> Option<String> {
    let body = std::fs::read_to_string(dir.join("package.json")).ok()?;
    let package = serde_json::from_str::<serde_json::Value>(&body).ok()?;
    package.get("version")?.as_str().map(str::to_owned)
}

/// The folder matches this Launcher's version.
pub fn is_current(dir: &Path) -> bool {
    package_version(dir).as_deref() == Some(env!("CARGO_PKG_VERSION"))
}

pub fn resolve_mcp_dir(dir: &Path) -> Option<PathBuf> {
    if is_mcp_dir(dir) {
        return Some(dir.to_path_buf());
    }
    let nested = dir.join("mcp");
    is_mcp_dir(&nested).then_some(nested)
}

pub fn find_existing_mcp() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = dirs::document_dir() {
        candidates.extend([
            dir.join("MCP").join("ShardBrowser").join("mcp"),
            dir.join("MCP").join("mcp"),
            dir.join("ShardBrowser").join("mcp"),
            dir.join("GitHub").join("ShardBrowser").join("mcp"),
            dir.join("mcp"),
        ]);
    }
    if let Some(dir) = dirs::download_dir() {
        candidates.push(dir.join("mcp"));
    }
    if let Some(dir) = dirs::desktop_dir() {
        candidates.push(dir.join("mcp"));
    }
    candidates.into_iter().find_map(|p| resolve_mcp_dir(&p))
}

/// Check the archive against its line in a `sha256sum` manifest (text or binary mode).
fn verify_archive_checksum(bytes: &[u8], sums: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let expected = sums
        .lines()
        .find_map(|line| {
            let (hash, name) = line.trim().split_once(char::is_whitespace)?;
            (name.trim_start().trim_start_matches('*') == MCP_ARCHIVE_NAME)
                .then(|| hash.to_ascii_lowercase())
        })
        .ok_or_else(|| anyhow::anyhow!(crate::errcode::code("mcp.archiveChecksumMissing")))?;
    if format!("{:x}", Sha256::digest(bytes)) != expected {
        anyhow::bail!(crate::errcode::code("mcp.archiveChecksumMismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        download_destination, extract_archive, is_current, is_mcp_dir, package_version,
        verify_archive_checksum, MCP_TOP_DIR, SERVER_BINARY,
    };
    use std::path::{Path, PathBuf};

    // sha256("abc")
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// A fresh temp dir per test, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("shardx-mcp-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_package(dir: &Path, version: &str) {
        std::fs::write(
            dir.join("package.json"),
            format!(r#"{{ "name": "shardx-mcp", "version": "{version}", "private": true }}"#),
        )
        .unwrap();
        std::fs::write(dir.join(SERVER_BINARY), "").unwrap();
    }

    /// A release-shaped archive: files under the `ShardX-MCP/` wrapper.
    fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(gz);
        for (name, body) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("{MCP_TOP_DIR}/{name}"), *body)
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn a_fresh_folder_gets_the_files_and_no_backup() {
        let tmp = TempDir::new("extract-fresh");
        let bytes = archive(&[("README.md", b"new readme"), ("package.json", b"{}")]);
        let backup = extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).unwrap();
        assert_eq!(backup, None);
        assert_eq!(
            std::fs::read(tmp.0.join("README.md")).unwrap(),
            b"new readme"
        );
        assert!(!tmp.0.join(".bk").exists());
    }

    #[test]
    fn an_edited_file_is_saved_before_an_update_replaces_it() {
        // The operator's own checkout, never written by this launcher: README
        // edited locally, package.json identical to the release.
        let tmp = TempDir::new("extract-backup");
        std::fs::write(tmp.0.join("README.md"), "my local notes").unwrap();
        std::fs::write(tmp.0.join("package.json"), "{}").unwrap();
        let bytes = archive(&[("README.md", b"release readme"), ("package.json", b"{}")]);

        let bk = tmp.0.join(".bk");
        let backup = extract_archive(&bytes, &tmp.0, &bk).unwrap();

        assert_eq!(backup.as_deref(), Some(bk.as_path()));
        assert_eq!(
            std::fs::read_to_string(bk.join("README.md")).unwrap(),
            "my local notes"
        );
        // Unchanged files are not copied: the backup holds only what was lost.
        assert!(!bk.join("package.json").exists());
        assert_eq!(
            std::fs::read(tmp.0.join("README.md")).unwrap(),
            b"release readme"
        );
    }

    #[test]
    fn a_plain_version_update_saves_nothing() {
        // Every release changes README and package.json; only an edit counts.
        let tmp = TempDir::new("extract-upgrade");
        let v1 = archive(&[("README.md", b"readme v1"), ("package.json", b"v1")]);
        let v2 = archive(&[("README.md", b"readme v2"), ("package.json", b"v2")]);
        assert_eq!(
            extract_archive(&v1, &tmp.0, &tmp.0.join(".bk1")).unwrap(),
            None
        );

        assert_eq!(
            extract_archive(&v2, &tmp.0, &tmp.0.join(".bk2")).unwrap(),
            None
        );
        assert_eq!(std::fs::read(tmp.0.join("package.json")).unwrap(), b"v2");
        assert!(!tmp.0.join(".bk2").exists());
    }

    #[test]
    fn an_edit_after_a_download_is_saved_on_the_next_update() {
        let tmp = TempDir::new("extract-edit-later");
        let v1 = archive(&[("README.md", b"readme v1"), ("package.json", b"v1")]);
        let v2 = archive(&[("README.md", b"readme v2"), ("package.json", b"v2")]);
        extract_archive(&v1, &tmp.0, &tmp.0.join(".bk1")).unwrap();
        std::fs::write(tmp.0.join("README.md"), "my notes on v1").unwrap();

        let bk = tmp.0.join(".bk2");
        assert_eq!(
            extract_archive(&v2, &tmp.0, &bk).unwrap().as_deref(),
            Some(bk.as_path())
        );
        assert_eq!(
            std::fs::read_to_string(bk.join("README.md")).unwrap(),
            "my notes on v1"
        );
        assert!(!bk.join("package.json").exists());
    }

    #[test]
    fn server_binaries_are_replaced_without_a_copy() {
        let tmp = TempDir::new("extract-binary");
        std::fs::write(tmp.0.join("shardx-mcp.exe"), "old windows build").unwrap();
        std::fs::write(tmp.0.join("shardx-mcp"), "old linux build").unwrap();
        let bytes = archive(&[
            ("shardx-mcp.exe", b"new windows"),
            ("shardx-mcp", b"new linux"),
        ]);

        assert_eq!(
            extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).unwrap(),
            None
        );
        assert_eq!(
            std::fs::read(tmp.0.join("shardx-mcp")).unwrap(),
            b"new linux"
        );
    }

    /// Two clients, each started from another release: the older one still runs
    /// the file an earlier update moved aside.
    #[cfg(windows)]
    #[test]
    fn an_update_works_while_older_servers_still_run() {
        let tmp = TempDir::new("extract-running");
        let run = |name: &str| {
            let exe = tmp.0.join(name);
            std::fs::copy(std::env::var("ComSpec").unwrap(), &exe).unwrap();
            std::process::Command::new(exe)
                .args(["/D", "/K"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut running = [run("shardx-mcp.old.exe"), run("shardx-mcp.exe")];
        std::fs::rename(
            tmp.0.join("shardx-mcp.old.exe"),
            tmp.0.join("shardx-mcp.old"),
        )
        .unwrap();
        std::fs::write(tmp.0.join("shardx-mcp.old-1"), "no longer used").unwrap();

        let bytes = archive(&[("shardx-mcp.exe", b"new windows")]);
        let done = extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk"));
        let files = || {
            let mut names: Vec<_> = std::fs::read_dir(&tmp.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.starts_with("shardx-mcp"))
                .collect();
            names.sort();
            names
        };
        let during = files();
        let server = std::fs::read(tmp.0.join("shardx-mcp.exe")).unwrap();
        for child in &mut running {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        done.unwrap();
        assert_eq!(server, b"new windows");
        assert_eq!(
            during,
            ["shardx-mcp.exe", "shardx-mcp.old", "shardx-mcp.old-1"]
        );

        // Nothing runs them any more: the next update clears them away. A virus
        // scanner may hold one for a moment.
        for attempt in 0.. {
            extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).unwrap();
            if files() == ["shardx-mcp.exe", "shardx-mcp.old"] {
                break;
            }
            assert!(attempt < 20, "{:?}", files());
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }

    /// `package.json` says which version is installed, so it must not change
    /// when the server could not be replaced.
    #[test]
    fn a_failed_update_still_reads_as_the_old_version() {
        let tmp = TempDir::new("extract-order");
        let old = r#"{"name":"shardx-mcp","version":"1.0.0"}"#;
        std::fs::write(tmp.0.join("package.json"), old).unwrap();
        // A folder where the release has a file: that write fails.
        std::fs::create_dir_all(tmp.0.join("shardx-mcp").join("x")).unwrap();
        let bytes = archive(&[
            (
                "package.json",
                br#"{"name":"shardx-mcp","version":"2.0.0"}"#,
            ),
            ("shardx-mcp", b"new linux"),
        ]);

        assert!(extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).is_err());
        assert_eq!(package_version(&tmp.0).as_deref(), Some("1.0.0"));
    }

    #[test]
    fn a_taken_backup_name_gets_a_suffix() {
        let tmp = TempDir::new("extract-suffix");
        std::fs::create_dir_all(tmp.0.join(".bk")).unwrap();
        std::fs::write(tmp.0.join("README.md"), "mine").unwrap();
        let bytes = archive(&[("README.md", b"release")]);

        let backup = extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).unwrap();
        assert_eq!(backup, Some(tmp.0.join(".bk-1")));
        assert_eq!(
            std::fs::read_to_string(tmp.0.join(".bk-1").join("README.md")).unwrap(),
            "mine"
        );
    }

    #[test]
    fn a_failure_after_the_backup_names_it_with_the_cause() {
        let tmp = TempDir::new("extract-fail");
        std::fs::write(tmp.0.join("README.md"), "mine").unwrap();
        // A folder where the release has a file: its write fails after README.
        std::fs::create_dir_all(tmp.0.join("package.json").join("x")).unwrap();
        let bytes = archive(&[("README.md", b"release"), ("package.json", b"{}")]);

        let bk = tmp.0.join(".bk");
        let err = extract_archive(&bytes, &tmp.0, &bk)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mcp.updateFailedBackupSaved"), "{err}");
        assert!(err.contains(".bk"), "{err}");
        assert_eq!(
            std::fs::read_to_string(bk.join("README.md")).unwrap(),
            "mine"
        );
    }

    #[test]
    fn a_retry_with_the_release_content_already_in_place_saves_nothing() {
        let tmp = TempDir::new("extract-retry");
        std::fs::write(tmp.0.join("README.md"), "release").unwrap();
        let bytes = archive(&[("README.md", b"release")]);
        assert_eq!(
            extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).unwrap(),
            None
        );
    }

    #[test]
    fn link_entries_are_skipped() {
        let tmp = TempDir::new("extract-link");
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        builder
            .append_link(
                &mut header,
                format!("{MCP_TOP_DIR}/escape"),
                "../../outside",
            )
            .unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_size(2);
        file.set_cksum();
        builder
            .append_data(&mut file, format!("{MCP_TOP_DIR}/package.json"), &b"{}"[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap().finish().unwrap();

        extract_archive(&bytes, &tmp.0, &tmp.0.join(".bk")).unwrap();
        assert!(std::fs::symlink_metadata(tmp.0.join("escape")).is_err());
        assert!(tmp.0.join("package.json").is_file());
    }

    #[test]
    fn archive_checksum_matches_text_and_binary_mode_lines() {
        let text = format!("{}  other.exe\n{ABC}  ShardX-MCP.tar.gz\n", "0".repeat(64));
        assert!(verify_archive_checksum(b"abc", &text).is_ok());
        let binary = format!("{}  *ShardX-MCP.tar.gz\r\n", ABC.to_uppercase());
        assert!(verify_archive_checksum(b"abc", &binary).is_ok());
    }

    #[test]
    fn archive_checksum_refuses_mismatch_and_missing_line() {
        let sums = format!("{ABC}  ShardX-MCP.tar.gz\n");
        let err = verify_archive_checksum(b"abd", &sums)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mcp.archiveChecksumMismatch"));
        let err = verify_archive_checksum(b"abc", &format!("{ABC}  ShardX-MCP.tar.gz.sig\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("mcp.archiveChecksumMissing"));
    }

    #[test]
    fn an_mcp_folder_is_the_package_json_and_the_server_binary() {
        let tmp = TempDir::new("detect");
        let dir = tmp.0.as_path();
        std::fs::write(dir.join("package.json"), r#"{ "name": "shardx-mcp" }"#).unwrap();
        // A git checkout's mcp/ (or a download from before the server binary) is not one.
        assert!(!is_mcp_dir(dir));
        std::fs::write(dir.join(SERVER_BINARY), "").unwrap();
        assert!(is_mcp_dir(dir));
        assert_eq!(package_version(dir), None);
        assert_eq!(super::resolve_mcp_dir(dir).as_deref(), Some(dir));
        // Another package beside a binary of that name is not ours.
        std::fs::write(dir.join("package.json"), r#"{ "name": "not-shardx-mcp" }"#).unwrap();
        assert!(!is_mcp_dir(dir));
    }

    #[test]
    fn download_destination_avoids_nested_mcp_when_repairing() {
        let tmp = TempDir::new("destination");
        let normal_parent = tmp.0.join("ShardBrowser");
        let existing_mcp = normal_parent.join("mcp");
        std::fs::create_dir_all(&existing_mcp).unwrap();
        write_package(&existing_mcp, "2.13.1");

        assert_eq!(download_destination(&normal_parent), existing_mcp);
        assert_eq!(download_destination(&existing_mcp), existing_mcp);
    }

    #[test]
    fn reads_downloaded_mcp_version() {
        let tmp = TempDir::new("version");
        write_package(&tmp.0, "0.1.11");
        assert_eq!(package_version(&tmp.0).as_deref(), Some("0.1.11"));
        assert!(!is_current(&tmp.0));
    }

    /// A v2.13 folder after this version's download: the Node files it had stay behind, and the
    /// folder is current and needs nothing installed.
    #[test]
    fn folder_upgraded_from_v2_13_is_current_whatever_node_left_behind() {
        let tmp = TempDir::new("upgrade");
        let dir = tmp.0.as_path();
        std::fs::write(
            dir.join("package.json"),
            r#"{ "name": "shardx-mcp", "version": "2.13.1",
                 "dependencies": { "@modelcontextprotocol/sdk": "^1", "zod": "^4" } }"#,
        )
        .unwrap();
        std::fs::write(dir.join(SERVER_BINARY), "").unwrap();
        std::fs::write(dir.join("index.js"), "").unwrap();
        std::fs::write(
            dir.join("package-lock.json"),
            r#"{ "packages": { "node_modules/zod": { "version": "4.6.7" } } }"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("node_modules").join("zod")).unwrap();
        assert!(is_mcp_dir(dir));
        assert!(!is_current(dir));

        write_package(dir, env!("CARGO_PKG_VERSION"));
        assert!(is_mcp_dir(dir));
        assert!(is_current(dir));
        assert_eq!(super::resolve_mcp_dir(dir).as_deref(), Some(dir));
    }
}
