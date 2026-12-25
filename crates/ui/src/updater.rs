//! Self-updater engine backed by GitHub Releases, `/usr/bin/curl`, SHA-256 verification,
//! `ditto` extraction, `codesign` validation, and atomic bundle swap on relaunch.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const GITHUB_REPO: &str = "nghiavt1302/SunTerm";
pub const RELEASE_API_URL: &str =
    "https://api.github.com/repos/nghiavt1302/SunTerm/releases/latest";
pub const ASSET_ZIP_NAME: &str = "SunTerm-arm64.zip";
pub const ASSET_CHECKSUMS_NAME: &str = "SHA256SUMS.txt";

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub tag_name: String,
    pub name: String,
    pub body: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub zip_download_url: Option<String>,
    pub zip_size_bytes: Option<u64>,
    pub checksums_download_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate { current: String },
    UpdateAvailable(ReleaseInfo),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateProgress {
    Downloading,
    Verifying,
    Extracting,
    ReadyToRestart,
}

/// Parse a semver-like string (`v1.2.3`, `1.2.3-beta.1`, `1.2.3+build`) into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = without_v.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Return `true` if `candidate` represents a strictly newer version than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Parse a `shasum -a 256` manifest (`<64-hex>  <filename>` or `<64-hex> *<filename>`).
/// Matches the basename of each path entry and normalizes the returned hex digest to lowercase.
pub fn parse_sha256sums(content: &str, filename: &str) -> Option<String> {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut iter = line.split_whitespace();
        let hash = iter.next()?;
        let raw_path = iter.next()?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let cleaned = raw_path.strip_prefix('*').unwrap_or(raw_path);
        let entry_name = Path::new(cleaned)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(cleaned);
        if entry_name == filename {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Query GitHub Releases for the latest SunTerm release.
pub fn check_latest_release_blocking() -> Result<UpdateCheckResult, String> {
    let user_agent = format!("SunTerm/{}", current_version());
    let output = Command::new("/usr/bin/curl")
        .args([
            "-sS",
            "-L",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
        ])
        .arg(format!("User-Agent: {user_agent}"))
        .args(["-w", "\n%{http_code}", RELEASE_API_URL])
        .output()
        .map_err(|e| format!("Failed to invoke curl: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("curl exited with status {}", output.status)
        } else {
            format!("Failed to check for updates: {stderr}")
        });
    }

    let raw = String::from_utf8(output.stdout)
        .map_err(|e| format!("Invalid UTF-8 response from GitHub: {e}"))?;
    let (body, status_str) = raw
        .rsplit_once('\n')
        .ok_or_else(|| "Malformed HTTP response from curl".to_string())?;
    let status_code: u16 = status_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid HTTP status code: {}", status_str.trim()))?;

    if status_code == 404 {
        return Ok(UpdateCheckResult::UpToDate {
            current: current_version().to_string(),
        });
    }
    if !(200..300).contains(&status_code) {
        return Err(format!("GitHub API returned HTTP {status_code}"));
    }

    let json: Value =
        serde_json::from_str(body).map_err(|e| format!("Failed to parse release JSON: {e}"))?;

    let tag_name = json
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "Release JSON missing tag_name".to_string())?
        .to_string();

    if !is_newer_version(current_version(), &tag_name) {
        return Ok(UpdateCheckResult::UpToDate {
            current: current_version().to_string(),
        });
    }

    let version = tag_name
        .strip_prefix('v')
        .or_else(|| tag_name.strip_prefix('V'))
        .unwrap_or(&tag_name)
        .to_string();
    let name = json
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&tag_name)
        .to_string();
    let release_body = json
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let html_url = json
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let published_at = json
        .get("published_at")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let mut zip_download_url = None;
    let mut zip_size_bytes = None;
    let mut checksums_download_url = None;

    if let Some(assets) = json.get("assets").and_then(Value::as_array) {
        for asset in assets {
            let Some(asset_name) = asset.get("name").and_then(Value::as_str) else {
                continue;
            };
            let url = asset
                .get("browser_download_url")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if asset_name == ASSET_ZIP_NAME {
                zip_download_url = url;
                zip_size_bytes = asset.get("size").and_then(Value::as_u64);
            } else if asset_name == ASSET_CHECKSUMS_NAME {
                checksums_download_url = url;
            }
        }
    }

    Ok(UpdateCheckResult::UpdateAvailable(ReleaseInfo {
        version,
        tag_name,
        name,
        body: release_body,
        html_url,
        published_at,
        zip_download_url,
        zip_size_bytes,
        checksums_download_url,
    }))
}

/// Walk ancestors of an executable path to locate the enclosing `.app` bundle containing `Contents/MacOS`.
pub(crate) fn find_app_bundle_from_exe(exe: &Path) -> Option<PathBuf> {
    for ancestor in exe.ancestors() {
        let is_app = ancestor
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"));
        if is_app && ancestor.join("Contents").join("MacOS").is_dir() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Detect the `.app` bundle for the currently running process, or `None` for dev builds.
pub fn detect_running_app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    find_app_bundle_from_exe(&exe)
}

/// Check whether `dir` is writable by creating and immediately removing a probe file.
pub fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".sunterm-write-probe-{}", Uuid::now_v7()));
    match File::options().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Failed to open {} for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read {} for hashing: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    let status = Command::new("/usr/bin/curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .status()
        .map_err(|e| format!("Failed to invoke curl for download: {e}"))?;

    if !status.success() {
        return Err(format!("Download failed (curl exited with {status})"));
    }
    Ok(())
}

fn stage_update_inner(
    staging_root: &Path,
    zip_url: &str,
    checksums_url: &str,
    on_stage: impl Fn(UpdateProgress),
) -> Result<PathBuf, String> {
    fs::create_dir_all(staging_root)
        .map_err(|e| format!("Failed to create staging directory: {e}"))?;

    let checksums_path = staging_root.join(ASSET_CHECKSUMS_NAME);
    let zip_path = staging_root.join(ASSET_ZIP_NAME);
    let extract_dir = staging_root.join("extracted");

    on_stage(UpdateProgress::Downloading);
    download_file(checksums_url, &checksums_path)?;
    download_file(zip_url, &zip_path)?;

    on_stage(UpdateProgress::Verifying);
    let checksums_text = fs::read_to_string(&checksums_path)
        .map_err(|e| format!("Failed to read checksums file: {e}"))?;
    let expected = parse_sha256sums(&checksums_text, ASSET_ZIP_NAME)
        .ok_or_else(|| format!("Checksum entry for {ASSET_ZIP_NAME} not found"))?;
    let actual = sha256_file_hex(&zip_path)?;
    if actual != expected {
        return Err(format!(
            "SHA-256 verification failed: expected {expected}, got {actual}"
        ));
    }

    on_stage(UpdateProgress::Extracting);
    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("Failed to create extraction directory: {e}"))?;
    let ditto_status = Command::new("/usr/bin/ditto")
        .args(["-xk"])
        .arg(&zip_path)
        .arg(&extract_dir)
        .status()
        .map_err(|e| format!("Failed to invoke ditto: {e}"))?;
    if !ditto_status.success() {
        return Err(format!(
            "Failed to extract update archive (ditto exited with {ditto_status})"
        ));
    }

    let extracted_app = extract_dir.join("SunTerm.app");
    if !extracted_app.is_dir() {
        return Err("Extracted archive does not contain SunTerm.app".to_string());
    }

    let codesign_status = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&extracted_app)
        .status()
        .map_err(|e| format!("Failed to invoke codesign: {e}"))?;
    if !codesign_status.success() {
        return Err(format!(
            "Code signature verification failed (codesign exited with {codesign_status})"
        ));
    }

    on_stage(UpdateProgress::ReadyToRestart);
    Ok(extracted_app)
}

/// Download, verify SHA-256, extract, and codesign-check a release into `/tmp/sunterm-update-<uuid>`.
/// Cleans up the staging directory on any error.
pub fn download_and_stage_update_blocking(
    release: &ReleaseInfo,
    on_stage: impl Fn(UpdateProgress),
) -> Result<PathBuf, String> {
    let zip_url = release
        .zip_download_url
        .as_deref()
        .ok_or_else(|| format!("Release {} is missing {ASSET_ZIP_NAME}", release.tag_name))?;
    let checksums_url = release
        .checksums_download_url
        .as_deref()
        .ok_or_else(|| {
            format!(
                "Release {} is missing {ASSET_CHECKSUMS_NAME}",
                release.tag_name
            )
        })?;

    let staging_root = PathBuf::from(format!("/tmp/sunterm-update-{}", Uuid::now_v7()));
    match stage_update_inner(&staging_root, zip_url, checksums_url, on_stage) {
        Ok(app_path) => Ok(app_path),
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_root);
            Err(err)
        }
    }
}

/// Spawn a detached helper shell script that waits for the current process to exit,
/// atomically swaps `staged_app` into `target_app`, cleans up backup & staging directories,
/// and relaunches the new app bundle via `open -n`.
pub fn spawn_swap_and_relaunch(staged_app: &Path, target_app: &Path) -> Result<(), String> {
    let staging_root = staged_app
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid staged app path").to_string()
        })?;

    let pid = std::process::id().to_string();
    let script = r#"
i=0
while kill -0 "$1" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 30 ]; then
        exit 1
    fi
    sleep 0.5
done
BACKUP="$2.bak.$$"
mv "$2" "$BACKUP" || exit 1
if ! mv "$3" "$2"; then
    mv "$BACKUP" "$2"
    exit 1
fi
rm -rf "$BACKUP" "$4"
open -n "$2"
"#;

    Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .arg("sunterm-updater")
        .arg(&pid)
        .arg(target_app)
        .arg(staged_app)
        .arg(staging_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to spawn updater swap script: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_semver_and_is_newer_version() {
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("V2.10.4-rc.1"), Some((2, 10, 4)));
        assert_eq!(parse_semver("3.0.1+build.42"), Some((3, 0, 1)));
        assert_eq!(parse_semver(" 1.2.3 "), Some((1, 2, 3)));
        assert_eq!(parse_semver("1.2"), None);
        assert_eq!(parse_semver("1.2.3.4"), None);
        assert_eq!(parse_semver("not-a-version"), None);

        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("0.2.0", "invalid"));
        assert!(!is_newer_version("invalid", "0.2.0"));
    }

    #[test]
    fn parse_sha256sums_formats() {
        let hex_upper = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
        let hex_lower = hex_upper.to_ascii_lowercase();

        let text = format!(
            "# comment line\n\
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  other.zip\n\
             {hex_upper}  SunTerm-arm64.zip\n"
        );
        assert_eq!(
            parse_sha256sums(&text, "SunTerm-arm64.zip").as_deref(),
            Some(hex_lower.as_str())
        );

        let binary_mode = format!("{hex_lower} *dist/release/SunTerm-arm64.zip\n");
        assert_eq!(
            parse_sha256sums(&binary_mode, "SunTerm-arm64.zip").as_deref(),
            Some(hex_lower.as_str())
        );

        let short_hash = "deadbeef  SunTerm-arm64.zip\n";
        assert_eq!(parse_sha256sums(short_hash, "SunTerm-arm64.zip"), None);
        assert_eq!(parse_sha256sums(&text, "Missing.zip"), None);
    }

    #[test]
    fn find_app_bundle_from_exe_cases() {
        let tmp = std::env::temp_dir().join(format!("sunterm-test-{}", Uuid::now_v7()));
        let app_dir = tmp.join("SunTerm.app");
        let macos_dir = app_dir.join("Contents").join("MacOS");
        fs::create_dir_all(&macos_dir).expect("create fake app bundle");
        let exe = macos_dir.join("SunTerm");

        assert_eq!(find_app_bundle_from_exe(&exe), Some(app_dir));

        let dev_exe = tmp.join("target").join("debug").join("sunterm");
        assert_eq!(find_app_bundle_from_exe(&dev_exe), None);

        let incomplete_app = tmp.join("Broken.app");
        let incomplete_exe = incomplete_app.join("Contents").join("bin").join("SunTerm");
        fs::create_dir_all(incomplete_exe.parent().unwrap()).expect("create incomplete bundle");
        assert_eq!(find_app_bundle_from_exe(&incomplete_exe), None);

        let _ = fs::remove_dir_all(&tmp);
    }
}
