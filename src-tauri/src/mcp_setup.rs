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
/// If `<dir>` already is the MCP folder, repair/update it in place.
pub async fn download_mcp(dir: &Path) -> Result<PathBuf> {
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

    let gz = flate2::read::GzDecoder::new(&bytes[..]);
    let mut archive = tar::Archive::new(gz);
    std::fs::create_dir_all(&dest)?;
    let mut extracted = 0usize;

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        // Strip the single top-level wrapper dir ("ShardX-MCP/") so files
        // land directly under dest/.
        let rel: PathBuf = path
            .strip_prefix(MCP_TOP_DIR)
            .unwrap_or(&path)
            .to_path_buf();
        // The archive now carries an executable: nothing may land outside dest/ or as a link.
        let kind = entry.header().entry_type();
        if rel.as_os_str().is_empty()
            || !(kind.is_dir() || kind.is_file())
            || !rel
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            continue;
        }
        let out = dest.join(&rel);
        if kind.is_dir() {
            std::fs::create_dir_all(&out)?;
        } else {
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Windows will not replace a running shardx-mcp.exe but lets it be renamed.
            let aside = out.with_extension("old");
            let moved = cfg!(windows) && rel == Path::new(SERVER_BINARY) && out.is_file() && {
                let _ = std::fs::remove_file(&aside);
                std::fs::rename(&out, &aside).is_ok()
            };
            if let Err(err) = entry.unpack(&out) {
                // Put the old binary back so clients still start.
                if moved {
                    let _ = std::fs::rename(&aside, &out);
                }
                return Err(err.into());
            }
            extracted += 1;
        }
    }
    if extracted == 0 {
        anyhow::bail!(crate::errcode::code("mcp.archiveEmpty"));
    }
    Ok(dest)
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
        download_destination, is_current, is_mcp_dir, package_version, verify_archive_checksum,
        SERVER_BINARY,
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
