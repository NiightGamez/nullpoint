use crate::{decode_chunked_body, send_http_and_read};
use arti_client::TorClient;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tor_rtcompat::PreferredRuntime;

pub const GITHUB_LATEST_RELEASE_HOST: &str = "api.github.com";
pub const GITHUB_LATEST_RELEASE_PATH: &str = "/repos/NiightGamez/nullpoint/releases/latest";
pub const GITHUB_RELEASES_FALLBACK_URL: &str = "https://github.com/NiightGamez/nullpoint/releases/latest";
pub const GITHUB_API_VERSION: &str = "2026-03-10";
pub const UPDATE_USER_AGENT: &str = "NullPoint-Update-Check";
const MAX_RELEASE_JSON_BYTES: usize = 512 * 1024;
const MAX_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_notes: String,
    pub html_url: String,
    pub published_at: String,
    pub policy: String,
    pub skipped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallUpdateResult {
    pub installed: bool,
    pub manual_required: bool,
    pub html_url: String,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseResponse {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

pub fn normalize_semver_tag(raw: &str) -> Result<semver::Version, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    semver::Version::parse(stripped)
        .map_err(|e| format!("Invalid release version '{raw}': {e}"))
}

pub fn is_newer_version(current_raw: &str, latest_raw: &str) -> Result<bool, String> {
    let current = normalize_semver_tag(current_raw)?;
    let latest = normalize_semver_tag(latest_raw)?;
    // Strictly reject downgrades and pre-release surprises.
    Ok(latest > current)
}

pub fn sanitize_github_release_url(raw: Option<&str>) -> String {
    if let Some(u) = raw.map(str::trim) {
        if u.starts_with("https://github.com/NiightGamez/nullpoint/") {
            return u.to_string();
        }
    }
    GITHUB_RELEASES_FALLBACK_URL.to_string()
}

pub fn detect_install_mode() -> &'static str {
    if std::env::var("FLATPAK_ID")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        return "flatpak";
    }
    if std::env::var("APPIMAGE")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        return "appimage";
    }
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.to_string_lossy();
        #[cfg(target_os = "windows")]
        {
            if s.to_ascii_lowercase().ends_with(".exe") {
                return "exe";
            }
        }
        #[cfg(target_os = "linux")]
        {
            if s.starts_with("/usr/") || s.starts_with("/opt/") {
                return "system-package";
            }
            if s.starts_with("/app/") {
                return "flatpak";
            }
        }
        #[cfg(target_os = "macos")]
        {
            if s.contains(".app/Contents/") {
                return "macos-bundle";
            }
        }
    }
    "portable"
}

pub fn build_install_guidance(mode: &str, html_url: &str) -> InstallUpdateResult {
    let message = match mode {
        "flatpak" => {
            "This copy of NullPoint is installed via Flatpak. Update with `flatpak update com.nullpoint.desktop` or download the latest release from GitHub."
        }
        "system-package" => {
            "This copy of NullPoint is installed as a system package (.deb / AUR). Update using your package manager or download the latest package from GitHub."
        }
        "appimage" | "exe" | "macos-bundle" => {
            "Automatic signed in-place updates activate once `tauri-plugin-updater >= 2.14.1` and `TAURI_SIGNING_PUBLIC_KEY` are configured for the release build. Please download the verified release from GitHub."
        }
        _ => {
            "Please download the latest signed release from GitHub Releases."
        }
    };
    InstallUpdateResult {
        installed: false,
        manual_required: true,
        html_url: sanitize_github_release_url(Some(html_url)),
        message: message.to_string(),
    }
}

pub async fn fetch_latest_release_via_tor(
    tor_client: Option<Arc<TorClient<PreferredRuntime>>>,
    current_version: &str,
    policy: &str,
) -> Result<UpdateCheckResult, String> {
    let client = tor_client
        .ok_or_else(|| "Tor circuit is not ready yet. Wait for Tor v3 to bootstrap before checking for updates.".to_string())?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth(),
    );

    let tor_stream = tokio::time::timeout(
        Duration::from_secs(20),
        client.connect((GITHUB_LATEST_RELEASE_HOST, 443u16)),
    )
    .await
    .map_err(|_| "Timed out connecting to GitHub API over Tor.".to_string())?
    .map_err(|e| format!("Tor connect error checking updates: {e}"))?;

    let server_name = rustls_pki_types::ServerName::try_from(GITHUB_LATEST_RELEASE_HOST.to_string())
        .map_err(|e| format!("Invalid TLS server name: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tls_stream = tokio::time::timeout(
        Duration::from_secs(15),
        connector.connect(server_name, tor_stream),
    )
    .await
    .map_err(|_| "Timed out during TLS handshake with GitHub API over Tor.".to_string())?
    .map_err(|e| format!("Tor TLS handshake failed: {e}"))?;

    let req = format!(
        "GET {GITHUB_LATEST_RELEASE_PATH} HTTP/1.1\r\nHost: {GITHUB_LATEST_RELEASE_HOST}\r\nUser-Agent: {UPDATE_USER_AGENT}\r\nAccept: application/vnd.github+json\r\nX-GitHub-Api-Version: {GITHUB_API_VERSION}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    let raw_resp = send_http_and_read(
        tls_stream,
        req.as_bytes(),
        MAX_RELEASE_JSON_BYTES + MAX_HEADER_BYTES,
    )
    .await?;

    let (hdr_end, sep_len) = if let Some(p) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
        (p, 4)
    } else if let Some(p) = raw_resp.windows(2).position(|w| w == b"\n\n") {
        (p, 2)
    } else {
        return Err("Malformed HTTP response from GitHub API.".to_string());
    };

    let headers_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let mut lines = headers_str.lines();
    let status_code: u16 = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "Invalid HTTP status line from GitHub API.".to_string())?;

    if status_code == 404 {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            update_available: false,
            release_notes: String::new(),
            html_url: GITHUB_RELEASES_FALLBACK_URL.to_string(),
            published_at: String::new(),
            policy: policy.to_string(),
            skipped: false,
        });
    }
    if !(200..300).contains(&status_code) {
        return Err(format!("GitHub API returned HTTP {status_code}."));
    }

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body_raw = &raw_resp[hdr_end + sep_len..];
    let body_bytes = if is_chunked {
        decode_chunked_body(body_raw, MAX_RELEASE_JSON_BYTES)
    } else {
        let end = body_raw.len().min(MAX_RELEASE_JSON_BYTES);
        body_raw[..end].to_vec()
    };

    let parsed: GithubReleaseResponse = serde_json::from_slice(&body_bytes)
        .map_err(|e| format!("Failed parsing GitHub release JSON: {e}"))?;

    if parsed.draft || parsed.prerelease {
        return Ok(UpdateCheckResult {
            current_version: current_version.to_string(),
            latest_version: current_version.to_string(),
            update_available: false,
            release_notes: String::new(),
            html_url: sanitize_github_release_url(parsed.html_url.as_deref()),
            published_at: parsed.published_at.unwrap_or_default(),
            policy: policy.to_string(),
            skipped: false,
        });
    }

    let latest_ver = normalize_semver_tag(&parsed.tag_name)?;
    let update_available = is_newer_version(current_version, &parsed.tag_name)?;

    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version: latest_ver.to_string(),
        update_available,
        release_notes: parsed.body.unwrap_or_default().chars().take(16_384).collect(),
        html_url: sanitize_github_release_url(parsed.html_url.as_deref()),
        published_at: parsed.published_at.unwrap_or_default(),
        policy: policy.to_string(),
        skipped: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_upgrade_and_downgrade_rejection() {
        assert!(is_newer_version("0.2.5", "v0.2.6").unwrap());
        assert!(is_newer_version("0.2.5", "0.3.0").unwrap());
        assert!(!is_newer_version("0.2.5", "v0.2.5").unwrap());
        assert!(!is_newer_version("0.2.5", "0.2.5").unwrap());
        // Downgrades must always be rejected
        assert!(!is_newer_version("0.2.5", "v0.2.4").unwrap());
        assert!(!is_newer_version("0.2.5", "0.1.9").unwrap());
        assert!(normalize_semver_tag("not-a-version").is_err());
    }

    #[test]
    fn test_sanitize_github_release_url_blocks_spoofs() {
        assert_eq!(
            sanitize_github_release_url(Some(
                "https://github.com/NiightGamez/nullpoint/releases/tag/v0.2.6"
            )),
            "https://github.com/NiightGamez/nullpoint/releases/tag/v0.2.6"
        );
        assert_eq!(
            sanitize_github_release_url(Some("javascript:alert(1)")),
            GITHUB_RELEASES_FALLBACK_URL
        );
        assert_eq!(
            sanitize_github_release_url(Some("https://evil.example/fake.exe")),
            GITHUB_RELEASES_FALLBACK_URL
        );
    }

    #[test]
    fn test_build_install_guidance_is_manual_and_safe() {
        let flat = build_install_guidance(
            "flatpak",
            "https://github.com/NiightGamez/nullpoint/releases/tag/v0.2.6",
        );
        assert!(flat.manual_required);
        assert!(!flat.installed);
        assert!(flat.message.contains("flatpak update"));

        let sys = build_install_guidance("system-package", "https://evil.example/x");
        assert!(sys.manual_required);
        assert_eq!(sys.html_url, GITHUB_RELEASES_FALLBACK_URL);
    }
}
