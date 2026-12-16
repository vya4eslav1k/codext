//! Launch a fresh, cache-free browser window for OAuth sign-in / registration.
//!
//! When session VPN isolation (or explicit proxy env vars) is active, routes the
//! ephemeral browser window strictly through the session proxy while bypassing
//! loopback callbacks (`localhost;127.0.0.1;[::1]`).

use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use codex_http_client::SessionVpnDecision;

const BROWSER_BIN_ENV: &str = "CODEX_AUTH_BROWSER_BIN";
const CLEAN_BROWSER_ENV: &str = "CODEX_AUTH_CLEAN_BROWSER";
const LOGIN_PROXY_ENV: &str = "CODEX_AUTH_LOGIN_PROXY";
const PINNED_PROXY_ENV: &str = "CODEX_AUTH_PINNED_PROXY";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrowserKind {
    Chromium,
    Firefox,
    Custom,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn detect_browser() -> Option<(PathBuf, BrowserKind)> {
    if let Ok(explicit) = std::env::var(BROWSER_BIN_ENV) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let lower = trimmed.to_ascii_lowercase();
            let kind = if lower.contains("firefox") {
                BrowserKind::Firefox
            } else if lower.contains("chrome")
                || lower.contains("chromium")
                || lower.contains("brave")
                || lower.contains("edge")
            {
                BrowserKind::Chromium
            } else {
                BrowserKind::Custom
            };
            return Some((PathBuf::from(trimmed), kind));
        }
    }

    #[cfg(target_os = "macos")]
    {
        for path in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ] {
            if Path::new(path).is_file() {
                return Some((PathBuf::from(path), BrowserKind::Chromium));
            }
        }
        let firefox = "/Applications/Firefox.app/Contents/MacOS/firefox";
        if Path::new(firefox).is_file() {
            return Some((PathBuf::from(firefox), BrowserKind::Firefox));
        }
    }

    #[cfg(target_os = "linux")]
    {
        for name in [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "brave-browser",
            "microsoft-edge",
        ] {
            if let Some(path) = find_in_path(name) {
                return Some((path, BrowserKind::Chromium));
            }
        }
        if let Some(path) = find_in_path("firefox") {
            return Some((path, BrowserKind::Firefox));
        }
    }

    None
}

fn validate_loopback_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https" | "socks5" | "socks5h" | "socks") {
        return None;
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !is_loopback || parsed.port().is_none() {
        return None;
    }
    // Strip any embedded credentials so secrets never appear in browser argv / `ps`.
    let mut sanitized = parsed;
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    Some(sanitized.to_string().trim_end_matches('/').to_string())
}

fn resolve_session_proxy_url() -> io::Result<Option<String>> {
    // 1. Always honor explicit validated loopback login proxy injected by `codex-auth login`.
    for key in [LOGIN_PROXY_ENV, PINNED_PROXY_ENV] {
        if let Ok(val) = std::env::var(key)
            && let Some(clean_loopback) = validate_loopback_proxy_url(&val)
        {
            return Ok(Some(clean_loopback));
        }
    }

    // 2. When VPN isolation is enabled, NEVER allow ambient HTTP_PROXY/HTTPS_PROXY env vars
    // to bypass strict gateway validation!
    if codex_http_client::is_session_vpn_enabled() {
        let Some(codex_home) = codex_http_client::resolve_codex_home() else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hermetic VPN isolation is enabled but CODEX_HOME could not be resolved",
            ));
        };
        match codex_http_client::evaluate_session_vpn_for_home(&codex_home, true) {
            SessionVpnDecision::EnforceGateway { proxy_url, .. } => {
                let sanitized = validate_loopback_proxy_url(&proxy_url).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "Hermetic VPN gateway proxy URL is not a valid loopback endpoint",
                    )
                })?;
                return Ok(Some(sanitized));
            }
            SessionVpnDecision::Blocked { reason } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Hermetic VPN isolation blocked browser launch: {reason}"),
                ));
            }
            SessionVpnDecision::Disabled => {}
        }
    }

    // 3. Only when VPN isolation is NOT enabled, honor ambient proxy env vars if present.
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
    }

    Ok(None)
}

fn clean_browser_disabled_by_env() -> bool {
    std::env::var(CLEAN_BROWSER_ENV)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "0" | "false" | "FALSE" | "no"))
}

fn sweep_stale_browser_profiles(base: &Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(2 * 60 * 60))
        .unwrap_or(UNIX_EPOCH);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("codext-clean-browser-") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_dir()
            && meta.modified().is_ok_and(|m| m < cutoff)
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn create_private_profile_dir() -> io::Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = codex_http_client::resolve_codex_home()
        .map(|home| home.join("vpn-runtime"))
        .filter(|dir| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                if !dir.exists() {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(dir)
                        .is_ok()
                } else {
                    true
                }
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir_all(dir).is_ok()
            }
        })
        .unwrap_or_else(std::env::temp_dir);
    sweep_stale_browser_profiles(&base);
    let profile_dir = base.join(format!("codext-clean-browser-{}-{stamp}", std::process::id()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&profile_dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&profile_dir)?;
    }

    Ok(profile_dir)
}

/// Opens `url` in a brand-new, cache-free, incognito browser window with an
/// ephemeral user profile directory and (when configured) session proxy flags.
///
/// When VPN isolation is enabled, fails closed instead of falling back to the
/// default system browser (which would leak traffic outside the session VPN).
pub fn open_clean_login_browser(url: &str) -> io::Result<()> {
    let vpn_enabled = codex_http_client::is_session_vpn_enabled();
    let proxy_url = resolve_session_proxy_url()?;

    if clean_browser_disabled_by_env() {
        if vpn_enabled {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "clean-browser launch cannot be bypassed while strict VPN isolation is enabled",
            ));
        }
        return webbrowser::open(url);
    }

    let Some((browser_path, kind)) = detect_browser() else {
        if vpn_enabled || proxy_url.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no supported Chromium or Firefox browser found for isolated VPN login; set CODEX_AUTH_BROWSER_BIN",
            ));
        }
        return webbrowser::open(url);
    };

    let mut cmd = Command::new(&browser_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ] {
        cmd.env_remove(var);
    }
    if let Some(ref proxy) = proxy_url {
        for var in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env(var, proxy);
        }
        cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
        cmd.env("no_proxy", "localhost,127.0.0.1,::1");
    }

    match kind {
        BrowserKind::Chromium => {
            let profile_dir = create_private_profile_dir()?;
            cmd.arg(format!("--user-data-dir={}", profile_dir.display()))
                .arg("--incognito")
                .arg("--new-window")
                .arg("--no-first-run")
                .arg("--no-default-browser-check")
                .arg("--disable-application-cache")
                .arg("--disk-cache-size=1")
                .arg("--media-cache-size=1");
            if let Some(ref proxy) = proxy_url {
                cmd.arg(format!("--proxy-server={proxy}"))
                    .arg("--proxy-bypass-list=localhost;127.0.0.1;[::1]")
                    .arg("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
                    .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            }
            cmd.arg(url);
        }
        BrowserKind::Firefox => {
            let profile_dir = create_private_profile_dir()?;
            let mut prefs = String::from(
                "user_pref(\"browser.cache.disk.enable\", false);\n\
                 user_pref(\"browser.cache.memory.enable\", false);\n\
                 user_pref(\"browser.privatebrowsing.autostart\", true);\n",
            );
            if let Some(ref proxy) = proxy_url {
                let parsed = url::Url::parse(proxy).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid VPN proxy URL for Firefox login: {err}"),
                    )
                })?;
                let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default())
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "VPN proxy URL for Firefox login is missing host or port",
                    ));
                };
                let scheme = parsed.scheme();
                if scheme == "socks5" || scheme == "socks5h" || scheme == "socks" {
                    prefs.push_str(&format!(
                        "user_pref(\"network.proxy.type\", 1);\n\
                         user_pref(\"network.proxy.socks\", \"{host}\");\n\
                         user_pref(\"network.proxy.socks_port\", {port});\n\
                         user_pref(\"network.proxy.socks_version\", 5);\n\
                         user_pref(\"network.proxy.socks_remote_dns\", true);\n\
                         user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1, ::1\");\n\
                         user_pref(\"network.trr.mode\", 5);\n\
                         user_pref(\"media.peerconnection.enabled\", false);\n"
                    ));
                } else {
                    prefs.push_str(&format!(
                        "user_pref(\"network.proxy.type\", 1);\n\
                         user_pref(\"network.proxy.http\", \"{host}\");\n\
                         user_pref(\"network.proxy.http_port\", {port});\n\
                         user_pref(\"network.proxy.ssl\", \"{host}\");\n\
                         user_pref(\"network.proxy.ssl_port\", {port});\n\
                         user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1, ::1\");\n\
                         user_pref(\"network.trr.mode\", 5);\n\
                         user_pref(\"media.peerconnection.enabled\", false);\n"
                    ));
                }
            }
            std::fs::write(profile_dir.join("user.js"), prefs)?;
            cmd.arg("-no-remote")
                .arg("-profile")
                .arg(&profile_dir)
                .arg("-private-window")
                .arg(url);
        }
        BrowserKind::Custom => {
            if vpn_enabled {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "custom browser binary cannot guarantee proxy isolation while strict VPN isolation is enabled; use Chromium or Firefox",
                ));
            }
            cmd.arg(url);
        }
    }

    cmd.spawn().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::validate_loopback_proxy_url;

    #[test]
    fn validate_loopback_proxy_url_accepts_loopback_and_strips_creds() {
        assert_eq!(
            validate_loopback_proxy_url("http://user:secret@127.0.0.1:17890"),
            Some("http://127.0.0.1:17890".to_string())
        );
        assert_eq!(
            validate_loopback_proxy_url("http://localhost:18200"),
            Some("http://localhost:18200".to_string())
        );
        assert_eq!(validate_loopback_proxy_url("http://example.com:8080"), None);
        assert_eq!(validate_loopback_proxy_url("127.0.0.1:17890"), None);
    }
}
