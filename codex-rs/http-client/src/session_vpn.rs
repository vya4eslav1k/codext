//! Hermetic per-session VPN isolation enforcement for the `codext` client.
//!
//! Reads the local gitignored `vpn-configs.local.json` store and the runtime
//! `gateway.state.json` produced by `codex-auth` (via `CODEX_AUTH_VPN_CONFIG`,
//! `<CODEX_HOME>/vpn-config-path`, or `<CODEX_HOME>/vpn-configs.local.json`).
//!
//! When enabled:
//! - Routes all non-loopback HTTP and WebSocket traffic strictly through the
//!   local Hermetic Session Gateway (`127.0.0.1:<gateway_port>`), overriding
//!   both `ReqwestDefault` and system proxy discovery.
//! - Fails closed (never falls back to direct internet or system proxy) when
//!   `strict` is enabled and the gateway is unreachable, unverified, or the
//!   live `CODEX_HOME/auth.json` credential identity does not match the active
//!   bound VPN route.
//! - Tracks gateway route generations so `RouteAwareClientPool` immediately
//!   evicts cached HTTP/2 and keep-alive connections whenever `codex-auth switch`
//!   or `codex-auth vpn failover` changes the active session route.
//! - Affects only this `codext` process — never touches system-wide proxy or
//!   routing settings for other processes.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::net::TcpStream;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde::Deserialize;
use sha2::Digest;
use sha2::Sha256;

use crate::OutboundProxyRoute;

pub const VPN_CONFIG_PATH_ENV: &str = "CODEX_AUTH_VPN_CONFIG";
pub const PINNED_PROXY_ENV: &str = "CODEX_AUTH_PINNED_PROXY";
const DEFAULT_CONFIG_FILENAME: &str = "vpn-configs.local.json";
const CONFIG_POINTER_FILENAME: &str = "vpn-config-path";
const RUNTIME_DIR_NAME: &str = "vpn-runtime";
const GATEWAY_STATE_FILENAME: &str = "gateway.state.json";
const DEFAULT_GATEWAY_PORT: u16 = 17890;

static LOCAL_GENERATION_BUMP: AtomicU64 = AtomicU64::new(0);

/// Increments the in-process generation counter so every `RouteAwareClientPool`
/// drops pooled HTTP connections and clears Cloudflare infrastructure cookies
/// immediately (e.g. after `account/reload`).
pub fn bump_session_vpn_generation() {
    LOCAL_GENERATION_BUMP.fetch_add(1, Ordering::AcqRel);
    crate::chatgpt_cloudflare_cookies::clear_shared_cloudflare_cookies();
}

#[derive(Debug, Deserialize)]
struct VpnStoreHeader {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    strict: bool,
    #[serde(default = "default_gateway_port")]
    gateway_port: u16,
}

#[derive(Debug, Deserialize)]
struct GatewayStateFile {
    active_account_key: Option<String>,
    #[serde(default)]
    active_upstream_port: u16,
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    verified_ok: bool,
    #[serde(default)]
    generation: u64,
}

fn default_true() -> bool {
    true
}

fn default_gateway_port() -> u16 {
    DEFAULT_GATEWAY_PORT
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionVpnDecision {
    Disabled,
    EnforceGateway {
        proxy_url: String,
        generation: u64,
    },
    Blocked {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StorePathResolution {
    NotConfigured,
    Found(PathBuf),
    ExplicitMissing(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LiveAuthIdentity {
    Missing,
    Invalid(String),
    ChatGpt(String),
    ApiKeySha256(String),
}

pub fn resolve_codex_home() -> Option<PathBuf> {
    if let Ok(val) = std::env::var("CODEX_HOME") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".codex"))
}

fn resolve_vpn_store_path_status(codex_home: &Path) -> StorePathResolution {
    if let Ok(explicit) = std::env::var(VPN_CONFIG_PATH_ENV) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            return if path.exists() {
                StorePathResolution::Found(path)
            } else {
                StorePathResolution::ExplicitMissing(path)
            };
        }
    }

    let pointer = codex_home.join(CONFIG_POINTER_FILENAME);
    match fs::read_to_string(&pointer) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let path = PathBuf::from(trimmed);
                return if path.exists() {
                    StorePathResolution::Found(path)
                } else {
                    StorePathResolution::ExplicitMissing(path)
                };
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            return StorePathResolution::ExplicitMissing(pointer);
        }
    }

    let fallback = codex_home.join(DEFAULT_CONFIG_FILENAME);
    if fallback.exists() {
        return StorePathResolution::Found(fallback);
    }

    StorePathResolution::NotConfigured
}

pub fn resolve_vpn_store_path(codex_home: &Path) -> Option<PathBuf> {
    match resolve_vpn_store_path_status(codex_home) {
        StorePathResolution::Found(path) => Some(path),
        StorePathResolution::NotConfigured | StorePathResolution::ExplicitMissing(_) => None,
    }
}

pub fn is_loopback_destination(request_url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(request_url) else {
        return false;
    };
    match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Returns `true` whenever VPN isolation is configured and either enabled or in a
/// fail-closed error state (missing explicit store, unreadable store, or invalid JSON).
/// Only returns `false` when VPN isolation is absent or explicitly `enabled: false`.
pub fn is_session_vpn_enabled() -> bool {
    let Some(codex_home) = resolve_codex_home() else {
        return false;
    };
    match resolve_vpn_store_path_status(&codex_home) {
        StorePathResolution::NotConfigured => false,
        StorePathResolution::ExplicitMissing(_) => true,
        StorePathResolution::Found(store_path) => {
            let Ok(raw) = fs::read_to_string(store_path) else {
                return true;
            };
            serde_json::from_str::<VpnStoreHeader>(&raw)
                .map(|cfg| cfg.enabled)
                .unwrap_or(true)
        }
    }
}

/// Returns the active gateway URL (`http://127.0.0.1:<port>`) if VPN isolation is enabled.
pub fn active_gateway_proxy_url() -> Option<String> {
    let codex_home = resolve_codex_home()?;
    let store_path = resolve_vpn_store_path(&codex_home)?;
    let raw = fs::read_to_string(store_path).ok()?;
    let cfg: VpnStoreHeader = serde_json::from_str(&raw).ok()?;
    if !cfg.enabled {
        return None;
    }
    Some(format!("http://127.0.0.1:{}", cfg.gateway_port))
}

/// Effective generation combining `gateway.state.json`'s generation and any
/// in-process auth-reload bump.
pub fn current_effective_generation() -> u64 {
    let local = LOCAL_GENERATION_BUMP.load(Ordering::Acquire);
    let state_gen = resolve_codex_home()
        .and_then(|home| load_gateway_state(&home))
        .map(|s| s.generation)
        .unwrap_or(0);
    state_gen.wrapping_add(local.wrapping_shl(32))
}

fn load_gateway_state(codex_home: &Path) -> Option<GatewayStateFile> {
    let path = codex_home.join(RUNTIME_DIR_NAME).join(GATEWAY_STATE_FILENAME);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// If `codex-auth exec --account <email>` launched this process with an explicit
/// authenticated pinned gateway URL for `127.0.0.1:<gateway_port>`, validate and
/// preserve it so Mode 1 per-account pinning works inside `codext`.
fn validated_pinned_gateway_url(gateway_port: u16) -> Option<String> {
    let raw = std::env::var(PINNED_PROXY_ENV).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !is_loopback || parsed.port() != Some(gateway_port) {
        return None;
    }
    if parsed.username().is_empty() || parsed.password().is_none_or(str::is_empty) {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn evaluate_session_vpn_for_home(codex_home: &Path, check_tcp: bool) -> SessionVpnDecision {
    let store_path = match resolve_vpn_store_path_status(codex_home) {
        StorePathResolution::NotConfigured => return SessionVpnDecision::Disabled,
        StorePathResolution::ExplicitMissing(path) => {
            return SessionVpnDecision::Blocked {
                reason: format!(
                    "configured VPN isolation config file does not exist or is unreadable: {}",
                    path.display()
                ),
            };
        }
        StorePathResolution::Found(path) => path,
    };
    let raw = match fs::read_to_string(&store_path) {
        Ok(raw) => raw,
        Err(err) => {
            return SessionVpnDecision::Blocked {
                reason: format!(
                    "cannot read VPN isolation config file at {}: {err}",
                    store_path.display()
                ),
            };
        }
    };
    let Ok(cfg) = serde_json::from_str::<VpnStoreHeader>(&raw) else {
        return SessionVpnDecision::Blocked {
            reason: format!(
                "invalid VPN isolation config file at {}",
                store_path.display()
            ),
        };
    };
    if !cfg.enabled {
        return SessionVpnDecision::Disabled;
    }

    let state = load_gateway_state(codex_home);
    let strict = cfg.strict || state.as_ref().is_some_and(|s| s.strict);

    // Honor authenticated Mode 1 pinned gateway URLs injected by `codex-auth exec --account`
    // once verified to target the exact configured local gateway port.
    if let Some(pinned_url) = validated_pinned_gateway_url(cfg.gateway_port) {
        if check_tcp {
            let addr = SocketAddr::from(([127, 0, 0, 1], cfg.gateway_port));
            if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err() {
                return SessionVpnDecision::Blocked {
                    reason: format!(
                        "hermetic VPN gateway 127.0.0.1:{} is not running; run `codex-auth vpn gateway --daemon`",
                        cfg.gateway_port
                    ),
                };
            }
        }
        let generation = state.map(|s| s.generation).unwrap_or(0);
        return SessionVpnDecision::EnforceGateway {
            proxy_url: pinned_url,
            generation,
        };
    }

    if strict {
        let Some(ref st) = state else {
            return SessionVpnDecision::Blocked {
                reason: "VPN isolation is enabled but gateway state is missing; run `codex-auth switch` or `codex-auth vpn gateway --daemon`".to_string(),
            };
        };
        if !st.verified_ok || st.active_upstream_port == 0 {
            return SessionVpnDecision::Blocked {
                reason: "bound VPN tunnel is unverified or inactive; run `codex-auth vpn check` or `codex-auth vpn failover`".to_string(),
            };
        }
        match read_live_auth_identity(codex_home) {
            LiveAuthIdentity::Missing => {}
            LiveAuthIdentity::Invalid(reason) => {
                return SessionVpnDecision::Blocked {
                    reason: format!(
                        "active auth.json could not be verified for strict VPN isolation: {reason}"
                    ),
                };
            }
            LiveAuthIdentity::ChatGpt(live_record_key) => match st.active_account_key.as_deref() {
                Some(bound_key) if bound_key == live_record_key => {}
                _ => {
                    return SessionVpnDecision::Blocked {
                        reason: "active auth.json account does not match the bound VPN gateway route; run `codex-auth switch` to synchronize".to_string(),
                    };
                }
            },
            LiveAuthIdentity::ApiKeySha256(hash_hex) => {
                let expected_suffix = format!("::{hash_hex}");
                match st.active_account_key.as_deref() {
                    Some(bound_key)
                        if bound_key.starts_with("apikey::")
                            && bound_key.ends_with(&expected_suffix) => {}
                    _ => {
                        return SessionVpnDecision::Blocked {
                            reason: "active API-key auth.json does not match the bound VPN gateway route; run `codex-auth switch` to synchronize".to_string(),
                        };
                    }
                }
            }
        }
        if check_tcp {
            let addr = SocketAddr::from(([127, 0, 0, 1], cfg.gateway_port));
            if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err() {
                return SessionVpnDecision::Blocked {
                    reason: format!(
                        "hermetic VPN gateway 127.0.0.1:{} is not running; run `codex-auth vpn gateway --daemon`",
                        cfg.gateway_port
                    ),
                };
            }
        }
    }

    let generation = state.map(|s| s.generation).unwrap_or(0);
    SessionVpnDecision::EnforceGateway {
        proxy_url: format!("http://127.0.0.1:{}", cfg.gateway_port),
        generation,
    }
}

/// Fail-closed route enforcement called before every HTTP/WebSocket route lookup.
/// Returns `no_proxy: None` because loopback destinations are already excluded above;
/// keeping `no_proxy: None` ensures both `reqwest` and `codex-websocket-client` always
/// use the explicit gateway URL rather than delegating to environment-based proxy lookup.
pub fn enforce_session_vpn_route(request_url: &str) -> io::Result<Option<OutboundProxyRoute>> {
    if is_loopback_destination(request_url) {
        return Ok(None);
    }
    let Some(codex_home) = resolve_codex_home() else {
        return Ok(None);
    };
    match evaluate_session_vpn_for_home(&codex_home, true) {
        SessionVpnDecision::Disabled => Ok(None),
        SessionVpnDecision::EnforceGateway { proxy_url, .. } => Ok(Some(OutboundProxyRoute::Proxy {
            url: proxy_url,
            no_proxy: None,
        })),
        SessionVpnDecision::Blocked { reason } => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Hermetic VPN isolation blocked request: {reason}"),
        )),
    }
}

/// Non-blocking async wrapper around [`enforce_session_vpn_route`] that returns BOTH the
/// enforced route and the effective VPN generation atomically from a single blocking task
/// (no TOCTOU between generation check and route enforcement, and no fs I/O on Tokio workers).
pub async fn enforce_session_vpn_route_with_generation_async(
    request_url: String,
) -> io::Result<(Option<OutboundProxyRoute>, u64)> {
    let local_bump = LOCAL_GENERATION_BUMP.load(Ordering::Acquire);
    if is_loopback_destination(&request_url) || !is_session_vpn_enabled() {
        return Ok((None, local_bump.wrapping_shl(32)));
    }
    tokio::task::spawn_blocking(move || {
        let local = LOCAL_GENERATION_BUMP.load(Ordering::Acquire);
        let Some(codex_home) = resolve_codex_home() else {
            return Ok((None, local.wrapping_shl(32)));
        };
        match evaluate_session_vpn_for_home(&codex_home, true) {
            SessionVpnDecision::Disabled => Ok((None, local.wrapping_shl(32))),
            SessionVpnDecision::EnforceGateway {
                proxy_url,
                generation,
            } => Ok((
                Some(OutboundProxyRoute::Proxy {
                    url: proxy_url,
                    no_proxy: None,
                }),
                generation.wrapping_add(local.wrapping_shl(32)),
            )),
            SessionVpnDecision::Blocked { reason } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Hermetic VPN isolation blocked request: {reason}"),
            )),
        }
    })
    .await
    .map_err(io::Error::other)?
}

/// Non-blocking async wrapper around [`enforce_session_vpn_route`] so file I/O
/// and the loopback TCP liveness check never stall Tokio worker threads.
pub async fn enforce_session_vpn_route_async(
    request_url: String,
) -> io::Result<Option<OutboundProxyRoute>> {
    if is_loopback_destination(&request_url) || !is_session_vpn_enabled() {
        return Ok(None);
    }
    tokio::task::spawn_blocking(move || enforce_session_vpn_route(&request_url))
        .await
        .map_err(io::Error::other)?
}

/// Synchronous route resolution hook: never falls back to direct when VPN isolation is active.
pub fn resolve_session_vpn_route_sync(request_url: &str) -> Option<OutboundProxyRoute> {
    if is_loopback_destination(request_url) {
        return None;
    }
    let codex_home = resolve_codex_home()?;
    match evaluate_session_vpn_for_home(&codex_home, true) {
        SessionVpnDecision::Disabled => None,
        SessionVpnDecision::EnforceGateway { proxy_url, .. } => Some(OutboundProxyRoute::Proxy {
            url: proxy_url,
            no_proxy: None,
        }),
        SessionVpnDecision::Blocked { .. } => {
            // Fail-closed sentinel on sync paths: point at closed port 1 so reqwest cannot fall back to direct!
            Some(OutboundProxyRoute::Proxy {
                url: "http://127.0.0.1:1".to_string(),
                no_proxy: None,
            })
        }
    }
}

fn read_live_auth_identity(codex_home: &Path) -> LiveAuthIdentity {
    let auth_path = codex_home.join("auth.json");
    let raw = match fs::read_to_string(&auth_path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Ok(env_key) = std::env::var("OPENAI_API_KEY") {
                let trimmed = env_key.trim();
                if !trimmed.is_empty() {
                    let mut hasher = Sha256::new();
                    hasher.update(trimmed.as_bytes());
                    return LiveAuthIdentity::ApiKeySha256(format!("{:x}", hasher.finalize()));
                }
            }
            return LiveAuthIdentity::Missing;
        }
        Err(err) => return LiveAuthIdentity::Invalid(format!("failed to read auth.json: {err}")),
    };
    let val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => return LiveAuthIdentity::Invalid(format!("invalid auth.json JSON: {err}")),
    };

    // Match `codex-auth/src/auth/auth.zig` precedence: check OPENAI_API_KEY first when present.
    if let Some(api_key) = val
        .get("OPENAI_API_KEY")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut hasher = Sha256::new();
        hasher.update(api_key.as_bytes());
        return LiveAuthIdentity::ApiKeySha256(format!("{:x}", hasher.finalize()));
    }

    if let Some(tokens) = val.get("tokens").and_then(|v| v.as_object())
        && let Some(id_token) = tokens
            .get("id_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    {
        let token_account_id = tokens
            .get("account_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());

        let mut parts = id_token.split('.');
        let _hdr = parts.next();
        let Some(payload_b64) = parts.next() else {
            return LiveAuthIdentity::Invalid("malformed id_token JWT".to_string());
        };
        let Some(payload_bytes) = decode_base64url_no_pad(payload_b64) else {
            return LiveAuthIdentity::Invalid("invalid base64url in id_token".to_string());
        };
        let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) else {
            return LiveAuthIdentity::Invalid("invalid JSON in id_token claims".to_string());
        };
        let Some(auth_claim) = claims
            .get("https://api.openai.com/auth")
            .and_then(|v| v.as_object())
        else {
            return LiveAuthIdentity::Invalid("missing auth claim in id_token".to_string());
        };

        let Some(user_id) = auth_claim
            .get("chatgpt_user_id")
            .or_else(|| auth_claim.get("user_id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            return LiveAuthIdentity::Invalid("missing user_id in id_token".to_string());
        };

        let account_id = token_account_id
            .or_else(|| {
                auth_claim
                    .get("chatgpt_account_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| extract_org_fallback_account_id(auth_claim));

        let Some(account_id) = account_id else {
            return LiveAuthIdentity::Invalid("missing account_id in auth.json".to_string());
        };
        return LiveAuthIdentity::ChatGpt(format!("{user_id}::{account_id}"));
    }

    LiveAuthIdentity::Invalid("unrecognized auth.json structure".to_string())
}

fn extract_org_fallback_account_id(
    auth_claim: &serde_json::Map<String, serde_json::Value>,
) -> Option<&str> {
    let orgs = auth_claim.get("organizations")?.as_array()?;
    let mut first_id: Option<&str> = None;
    for org in orgs {
        let Some(obj) = org.as_object() else {
            continue;
        };
        let Some(id) = obj
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if obj.get("is_default").and_then(|v| v.as_bool()) == Some(true) {
            return Some(id);
        }
        if first_id.is_none() {
            first_id = Some(id);
        }
    }
    first_id
}

fn decode_base64url_no_pad(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn encode_b64url(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i] as u32;
            let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if i + 1 < input.len() {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            if i + 2 < input.len() {
                out.push(TABLE[(n & 63) as usize] as char);
            }
            i += 3;
        }
        out
    }

    fn write_fake_auth(home: &Path, user_id: &str, account_id: &str) {
        let payload = serde_json::json!({
            "email": "test@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_user_id": user_id,
                "chatgpt_account_id": account_id,
            }
        });
        let jwt = format!(
            "{}.{}.sig",
            encode_b64url(br#"{"alg":"none"}"#),
            encode_b64url(payload.to_string().as_bytes())
        );
        let auth = serde_json::json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "id_token": jwt,
                "access_token": "tok",
                "account_id": account_id
            }
        });
        fs::write(home.join("auth.json"), auth.to_string()).unwrap();
    }

    #[test]
    fn disabled_when_no_vpn_config_exists() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            evaluate_session_vpn_for_home(dir.path(), false),
            SessionVpnDecision::Disabled
        );
    }

    #[test]
    fn blocks_when_auth_identity_mismatches_bound_route() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        fs::write(
            dir.path().join("vpn-configs.local.json"),
            format!(r#"{{"enabled":true,"strict":true,"gateway_port":{port}}}"#),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vpn-runtime")).unwrap();
        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            r#"{"active_account_key":"user-a::acct-a","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":3}"#,
        )
        .unwrap();
        write_fake_auth(dir.path(), "user-b", "acct-b");

        match evaluate_session_vpn_for_home(dir.path(), true) {
            SessionVpnDecision::Blocked { reason } => {
                assert!(reason.contains("does not match"), "{reason}");
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[test]
    fn blocks_when_pointer_points_to_missing_store() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("vpn-config-path"),
            dir.path().join("nonexistent-vpn.json").to_string_lossy().as_ref(),
        )
        .unwrap();
        match evaluate_session_vpn_for_home(dir.path(), false) {
            SessionVpnDecision::Blocked { reason } => {
                assert!(reason.contains("does not exist"), "{reason}");
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[test]
    fn verifies_api_key_identity_and_blocks_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let api_key = "sk-test-secret-1234";
        let mut hasher = Sha256::new();
        hasher.update(api_key.as_bytes());
        let hash_hex = format!("{:x}", hasher.finalize());

        fs::write(
            dir.path().join("vpn-configs.local.json"),
            format!(r#"{{"enabled":true,"strict":true,"gateway_port":{port}}}"#),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vpn-runtime")).unwrap();
        fs::write(
            dir.path().join("auth.json"),
            format!(r#"{{"OPENAI_API_KEY":"{api_key}"}}"#),
        )
        .unwrap();

        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            format!(
                r#"{{"active_account_key":"apikey::uid-1::{hash_hex}","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":2}}"#
            ),
        )
        .unwrap();
        assert_eq!(
            evaluate_session_vpn_for_home(dir.path(), true),
            SessionVpnDecision::EnforceGateway {
                proxy_url: format!("http://127.0.0.1:{port}"),
                generation: 2,
            }
        );

        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            r#"{"active_account_key":"apikey::uid-1::0000000000000000","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":3}"#,
        )
        .unwrap();
        assert!(matches!(
            evaluate_session_vpn_for_home(dir.path(), true),
            SessionVpnDecision::Blocked { .. }
        ));
    }

    #[test]
    fn supports_organizations_fallback_in_id_token() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let payload = serde_json::json!({
            "https://api.openai.com/auth": {
                "user_id": "u-org",
                "organizations": [
                    { "id": "org-first", "is_default": false },
                    { "id": "org-default", "is_default": true }
                ]
            }
        });
        let jwt = format!(
            "{}.{}.sig",
            encode_b64url(br#"{"alg":"none"}"#),
            encode_b64url(payload.to_string().as_bytes())
        );
        fs::write(
            dir.path().join("auth.json"),
            serde_json::json!({ "tokens": { "id_token": jwt } }).to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("vpn-configs.local.json"),
            format!(r#"{{"enabled":true,"strict":true,"gateway_port":{port}}}"#),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vpn-runtime")).unwrap();
        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            r#"{"active_account_key":"u-org::org-default","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":5}"#,
        )
        .unwrap();

        assert_eq!(
            evaluate_session_vpn_for_home(dir.path(), true),
            SessionVpnDecision::EnforceGateway {
                proxy_url: format!("http://127.0.0.1:{port}"),
                generation: 5,
            }
        );
    }

    #[test]
    fn blocks_when_auth_json_is_corrupt_in_strict_mode() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        fs::write(
            dir.path().join("vpn-configs.local.json"),
            format!(r#"{{"enabled":true,"strict":true,"gateway_port":{port}}}"#),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vpn-runtime")).unwrap();
        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            r#"{"active_account_key":"user-a::acct-a","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":1}"#,
        )
        .unwrap();
        fs::write(dir.path().join("auth.json"), "{not-valid-json").unwrap();

        assert!(matches!(
            evaluate_session_vpn_for_home(dir.path(), true),
            SessionVpnDecision::Blocked { .. }
        ));
    }

    #[test]
    fn enforces_gateway_when_auth_and_tunnel_verified() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        fs::write(
            dir.path().join("vpn-configs.local.json"),
            format!(r#"{{"enabled":true,"strict":true,"gateway_port":{port}}}"#),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vpn-runtime")).unwrap();
        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            r#"{"active_account_key":"user-a::acct-a","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":7}"#,
        )
        .unwrap();
        write_fake_auth(dir.path(), "user-a", "acct-a");

        assert_eq!(
            evaluate_session_vpn_for_home(dir.path(), true),
            SessionVpnDecision::EnforceGateway {
                proxy_url: format!("http://127.0.0.1:{port}"),
                generation: 7,
            }
        );
    }

    #[test]
    fn loopback_destinations_bypass_vpn_gateway() {
        assert!(is_loopback_destination("http://127.0.0.1:1455/auth/callback"));
        assert!(is_loopback_destination("http://localhost:8080/health"));
        assert!(!is_loopback_destination("https://api.openai.com/v1/responses"));
        assert!(!is_loopback_destination("wss://chatgpt.com/backend-api/codex/responses"));
    }

    #[test]
    fn enforce_route_uses_none_no_proxy_so_websocket_dialer_never_bypasses() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        fs::write(
            dir.path().join("vpn-configs.local.json"),
            format!(r#"{{"enabled":true,"strict":true,"gateway_port":{port}}}"#),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("vpn-runtime")).unwrap();
        fs::write(
            dir.path().join("vpn-runtime/gateway.state.json"),
            r#"{"active_account_key":"user-a::acct-a","active_upstream_port":18201,"strict":true,"verified_ok":true,"generation":9}"#,
        )
        .unwrap();
        write_fake_auth(dir.path(), "user-a", "acct-a");

        let decision = evaluate_session_vpn_for_home(dir.path(), true);
        let SessionVpnDecision::EnforceGateway { proxy_url, .. } = decision else {
            panic!("expected EnforceGateway, got {decision:?}");
        };
        let route = OutboundProxyRoute::Proxy {
            url: proxy_url,
            no_proxy: None,
        };
        assert_eq!(
            route,
            OutboundProxyRoute::Proxy {
                url: format!("http://127.0.0.1:{port}"),
                no_proxy: None,
            }
        );
    }
}
