// Download the MCP server source from the matching custom fork release into a user-chosen
// folder.  The app does NOT run or manage it — the user installs deps
// + registers it with their MCP client themselves (see
// rust/shardx-launcher/mcp/README.md).
//
// The bundle ships pre-packed: the shardx-mcp front door for Windows and
// Linux, the index.js it runs for the browser tools, package.json and
// README.md, with no node_modules / .gitignore noise.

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

/// The MCP server clients run. It starts index.js beside it for the tools it forwards.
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
    let bytes = reqwest::get(MCP_ARCHIVE_URL)
        .await
        .context(crate::errcode::code("mcp.cannotDownloadArchive"))?
        .error_for_status()
        .context(crate::errcode::code("mcp.archiveRequestRefused"))?
        .bytes()
        .await
        .context(crate::errcode::code("mcp.cannotReadArchive"))?;
    // The archive carries an executable: refuse it unless it matches the release manifest.
    let sums = reqwest::get(MCP_SUMS_URL)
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

pub fn is_mcp_dir(dir: &Path) -> bool {
    if !dir.join("index.js").is_file() || !dir.join("package.json").is_file() {
        return false;
    }
    std::fs::read_to_string(dir.join("package.json"))
        .map(|s| s.contains("\"shardx-mcp\""))
        .unwrap_or(false)
}

pub fn package_version(dir: &Path) -> Option<String> {
    let body = std::fs::read_to_string(dir.join("package.json")).ok()?;
    let package = serde_json::from_str::<serde_json::Value>(&body).ok()?;
    package.get("version")?.as_str().map(str::to_owned)
}

/// The folder matches this Launcher only with its front door: a git checkout or an
/// older download has index.js and package.json but no shardx-mcp, and needs repair.
pub fn is_current(dir: &Path) -> bool {
    package_version(dir).as_deref() == Some(env!("CARGO_PKG_VERSION"))
        && dir.join(SERVER_BINARY).is_file()
}

/// True when every runtime dependency declared by the downloaded MCP package
/// has a package manifest under node_modules. This intentionally checks the
/// package's own dependency list so future archive updates do not require a
/// matching Launcher code change. When the folder has a package-lock.json, the
/// installed version must also match the locked one: a repair overwrites the
/// files but keeps node_modules, and the new index.js may not run on the old
/// dependencies.
pub fn dependencies_installed(dir: &Path) -> bool {
    if !is_mcp_dir(dir) {
        return false;
    }
    let Ok(body) = std::fs::read_to_string(dir.join("package.json")) else {
        return false;
    };
    let Ok(package) = serde_json::from_str::<serde_json::Value>(&body) else {
        return false;
    };
    let Some(dependencies) = package.get("dependencies").and_then(|v| v.as_object()) else {
        return false;
    };
    let lock = std::fs::read_to_string(dir.join("package-lock.json"))
        .ok()
        .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok());
    !dependencies.is_empty()
        && dependencies.keys().all(|name| {
            let package_dir = dir.join("node_modules").join(Path::new(name));
            let Some(locked) = lock.as_ref().and_then(|lock| {
                lock.get("packages")?
                    .get(format!("node_modules/{name}"))?
                    .get("version")?
                    .as_str()
            }) else {
                return package_dir.join("package.json").is_file();
            };
            package_version(&package_dir).as_deref() == Some(locked)
        })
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
        dependencies_installed, download_destination, is_current, is_mcp_dir, package_version,
        verify_archive_checksum, SERVER_BINARY,
    };
    use std::path::Path;

    // sha256("abc")
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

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
    fn detects_downloaded_mcp_folder() {
        let dir = std::env::temp_dir().join(format!("shardx-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), "").unwrap();
        std::fs::write(dir.join("package.json"), r#"{ "name": "shardx-mcp" }"#).unwrap();

        assert!(is_mcp_dir(&dir));
        assert_eq!(package_version(&dir), None);
        assert_eq!(super::resolve_mcp_dir(&dir).as_deref(), Some(dir.as_path()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_destination_avoids_nested_mcp_when_repairing() {
        let base = std::env::temp_dir().join(format!(
            "shardx-mcp-destination-test-{}",
            std::process::id()
        ));
        let normal_parent = base.join("ShardBrowser");
        let existing_mcp = normal_parent.join("mcp");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&existing_mcp).unwrap();
        std::fs::write(existing_mcp.join("index.js"), "").unwrap();
        std::fs::write(
            existing_mcp.join("package.json"),
            r#"{ "name": "shardx-mcp" }"#,
        )
        .unwrap();

        assert_eq!(download_destination(&normal_parent), existing_mcp);
        assert_eq!(download_destination(&existing_mcp), existing_mcp);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn detects_installed_runtime_dependencies() {
        let dir = std::env::temp_dir().join(format!(
            "shardx-mcp-dependencies-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), "").unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{
                "name": "shardx-mcp",
                "dependencies": {
                    "@modelcontextprotocol/sdk": "^1",
                    "patchright": "^1",
                    "zod": "^4"
                }
            }"#,
        )
        .unwrap();

        assert!(!dependencies_installed(&dir));
        for dependency in ["@modelcontextprotocol/sdk", "patchright", "zod"] {
            let package_dir = dir.join("node_modules").join(Path::new(dependency));
            std::fs::create_dir_all(&package_dir).unwrap();
            std::fs::write(package_dir.join("package.json"), "{}").unwrap();
        }
        assert!(dependencies_installed(&dir));

        // A repair keeps node_modules: a version the new lockfile does not pin is missing.
        std::fs::write(
            dir.join("package-lock.json"),
            r#"{ "packages": {
                "node_modules/@modelcontextprotocol/sdk": { "version": "1.32.1" },
                "node_modules/patchright": { "version": "1.61.1" },
                "node_modules/zod": { "version": "4.6.7" }
            } }"#,
        )
        .unwrap();
        let manifest = |name: &str| {
            dir.join("node_modules")
                .join(Path::new(name))
                .join("package.json")
        };
        std::fs::write(
            manifest("@modelcontextprotocol/sdk"),
            r#"{ "version": "1.32.1" }"#,
        )
        .unwrap();
        std::fs::write(manifest("patchright"), r#"{ "version": "1.61.1" }"#).unwrap();
        std::fs::write(manifest("zod"), r#"{ "version": "3.25.76" }"#).unwrap();
        assert!(!dependencies_installed(&dir));
        std::fs::write(manifest("zod"), r#"{ "version": "4.6.7" }"#).unwrap();
        assert!(dependencies_installed(&dir));
        std::fs::write(
            manifest("@modelcontextprotocol/sdk"),
            r#"{ "version": "1.29.0" }"#,
        )
        .unwrap();
        assert!(!dependencies_installed(&dir));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_downloaded_mcp_version() {
        let dir =
            std::env::temp_dir().join(format!("shardx-mcp-version-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), "").unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{ "name": "shardx-mcp", "version": "0.1.11" }"#,
        )
        .unwrap();

        assert_eq!(package_version(&dir).as_deref(), Some("0.1.11"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn current_version_without_front_door_is_not_current() {
        let dir =
            std::env::temp_dir().join(format!("shardx-mcp-current-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), "").unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!(
                r#"{{ "name": "shardx-mcp", "version": "{}" }}"#,
                env!("CARGO_PKG_VERSION")
            ),
        )
        .unwrap();

        assert!(is_mcp_dir(&dir));
        assert!(!is_current(&dir));
        std::fs::write(dir.join(SERVER_BINARY), "").unwrap();
        assert!(is_current(&dir));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
