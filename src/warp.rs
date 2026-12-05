//! Free Cloudflare WARP account: register a new WireGuard key, read back the
//! tunnel addresses and server, and delete the account again.
//! API values are the ones the open-source wgcf client uses.

use crate::config::WarpAccount;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

const API: &str = "https://api.cloudflareclient.com/v0a1922";
const USER_AGENT: &str = "okhttp/3.12.1";
const CLIENT_VERSION: &str = "a-6.3-1922";
const DEFAULT_ENDPOINT: &str = "162.159.192.1:2408";
const DEFAULT_PORT: &str = "2408";

fn client() -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(20))
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())
}

/// Register a new free WARP device and return its keys and tunnel settings.
pub fn register() -> Result<WarpAccount, String> {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let body = json!({
        "key": B64.encode(public.as_bytes()),
        "install_id": "",
        "fcm_token": "",
        "tos": rfc3339_now(),
        "model": "PC",
        "type": "Android",
        "locale": "en_US"
    });
    let c = client()?;
    let resp: Value = c
        .post(format!("{API}/reg"))
        .header("CF-Client-Version", CLIENT_VERSION)
        .json(&body)
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("WARP registration failed: {e}"))?
        .json()
        .map_err(|e| format!("WARP registration: bad reply: {e}"))?;

    let id = str_at(&resp, &["id"])?;
    let token = str_at(&resp, &["token"])?;

    // A new device starts with WARP switched off: the handshake works but
    // Cloudflare drops all traffic. Switch it on (same call the official
    // client makes). The reply is the full device, with its config.
    let enabled: Value = c
        .patch(format!("{API}/reg/{id}"))
        .header("CF-Client-Version", CLIENT_VERSION)
        .bearer_auth(&token)
        .json(&json!({ "warp_enabled": true }))
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("WARP switch-on failed: {e}"))?
        .json()
        .map_err(|e| format!("WARP switch-on: bad reply: {e}"))?;
    if enabled.get("warp_enabled").and_then(Value::as_bool) == Some(false) {
        return Err("Cloudflare did not switch WARP on for the new account".into());
    }

    // Use the freshest reply that has a config; else read the device.
    let dev = if enabled.get("config").is_some() {
        enabled
    } else if resp.get("config").is_some() {
        resp
    } else {
        c.get(format!("{API}/reg/{id}"))
            .header("CF-Client-Version", CLIENT_VERSION)
            .bearer_auth(&token)
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("WARP device read failed: {e}"))?
            .json()
            .map_err(|e| format!("WARP device read: bad reply: {e}"))?
    };

    let peer = dev
        .pointer("/config/peers/0")
        .ok_or("WARP reply has no peer")?;
    Ok(WarpAccount {
        id,
        token,
        private_key: B64.encode(secret.to_bytes()),
        peer_public_key: str_at(peer, &["public_key"])?,
        endpoint: pick_endpoint(peer),
        address_v4: str_at(&dev, &["config", "interface", "addresses", "v4"])?,
        address_v6: str_at(&dev, &["config", "interface", "addresses", "v6"])?,
    })
}

/// Delete the WARP device. Best effort: a failure is only a warning.
pub fn deregister(acc: &WarpAccount) -> Result<(), String> {
    client()?
        .delete(format!("{API}/reg/{}", acc.id))
        .header("CF-Client-Version", CLIENT_VERSION)
        .bearer_auth(&acc.token)
        .send()
        .and_then(|r| r.error_for_status())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn str_at(v: &Value, path: &[&str]) -> Result<String, String> {
    let mut cur = v;
    for k in path {
        cur = cur.get(*k).ok_or_else(|| format!("WARP reply has no '{}'", path.join(".")))?;
    }
    cur.as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("WARP reply: '{}' is not text", path.join(".")))
}

/// Server IPv4 from "endpoint.v4" (often "x.x.x.x:0") with the port from
/// "endpoint.host" (often "engage.cloudflareclient.com:2408").
/// Using the IP means no DNS lookup is needed to bring the tunnel up.
fn pick_endpoint(peer: &Value) -> String {
    let port = peer
        .pointer("/endpoint/host")
        .and_then(Value::as_str)
        .and_then(|h| h.rsplit_once(':'))
        .map(|(_, p)| p)
        .filter(|p| p.parse::<u16>().map(|n| n > 0).unwrap_or(false))
        .unwrap_or(DEFAULT_PORT);
    peer.pointer("/endpoint/v4")
        .and_then(Value::as_str)
        .map(|s| s.split(':').next().unwrap_or(""))
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .map(|ip| format!("{ip}:{port}"))
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string())
}

/// Current UTC time as "YYYY-MM-DDTHH:MM:SS.000Z" (no date crate needed).
fn rfc3339_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    rfc3339(secs as i64)
}

fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(rfc3339(1_795_312_496), "2026-11-22T01:54:56.000Z");
    }

    #[test]
    fn endpoint_pick() {
        let p = json!({"endpoint":{"v4":"162.159.192.5:0","host":"engage.cloudflareclient.com:2408"}});
        assert_eq!(pick_endpoint(&p), "162.159.192.5:2408");
        let p = json!({"endpoint":{"v4":"bad","host":"x:0"}});
        assert_eq!(pick_endpoint(&p), DEFAULT_ENDPOINT);
        assert_eq!(pick_endpoint(&json!({})), DEFAULT_ENDPOINT);
    }
}
