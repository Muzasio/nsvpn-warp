//! Config file: one root-owned JSON file that holds every namespace, its
//! tunnel keys, its settings and its apps. Directory 0700, file 0600.
//!
//! Every setting has a default, so a new namespace works without changes.
//! Settings are changed with "key=value" pairs (CLI `--set`, `ns set`, window).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const CONFIG_DIR: &str = "/etc/nsvpn-warp";
const CONFIG_FILE: &str = "config.json";

/// WARP identity for one namespace (from Cloudflare's registration API).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WarpAccount {
    pub id: String,
    pub token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address_v4: String,
    pub address_v6: String,
}

/// A WireGuard tunnel imported from the user's own .conf file.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WgImport {
    /// Text for `wg setconf` (only WireGuard keys; wg-quick extras dropped).
    pub setconf: String,
    /// Tunnel addresses with prefix, e.g. "10.2.0.2/32".
    pub addresses: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Tunnel {
    #[default]
    Warp,
    /// WARP over MASQUE (HTTP/2 or HTTP/3 on port 443) through usque.
    /// Looks like normal HTTPS, for lines that throttle WireGuard.
    Masque,
    Wireguard,
    None,
}

impl Tunnel {
    pub fn as_str(self) -> &'static str {
        match self {
            Tunnel::Warp => "warp",
            Tunnel::Masque => "masque",
            Tunnel::Wireguard => "wireguard",
            Tunnel::None => "none",
        }
    }
}

pub const MASQUE_MODES: [&str; 2] = ["http2", "http3"];

/// Server names (SNI) usque can show. Some ISPs reset every link whose name
/// ends in cloudflareclient.com (usque's own default); Cloudflare's MASQUE
/// server accepts any of these. The first is the default.
pub const MASQUE_SNIS: [&str; 3] = ["www.cloudflare.com", "cloudflareaccess.com", "consumer-masque.cloudflareclient.com"];

/// (mode, sni) pairs Repair and the watchdog try, after the current one:
/// other names with the same mode first, then the other mode.
pub fn masque_candidates(mode: &str, sni: &str) -> Vec<(String, String)> {
    let other = if mode == "http2" { "http3" } else { "http2" };
    let mut names = vec![sni];
    names.extend(MASQUE_SNIS.iter().copied().filter(|n| *n != sni));
    [mode, other]
        .iter()
        .flat_map(|m| names.iter().map(move |n| (m.to_string(), n.to_string())))
        .filter(|(m, n)| !(m == mode && n == sni))
        .collect()
}

/// A plain DNS name: letters, digits, '-' and '.', 1-253 chars.
fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with(['.', '-'])
        && h.split('.').all(|l| !l.is_empty() && l.len() <= 63)
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

pub const WARP_PORTS: [u16; 4] = [2408, 500, 1701, 4500];

/// Known WARP server IPs. Some lines can't reach the server IP an account
/// is given, but can reach another one with the same keys.
pub const WARP_IPS: [&str; 5] = ["162.159.192.1", "162.159.193.10", "162.159.195.1", "188.114.96.1", "188.114.97.1"];

/// Endpoints the watchdog tries, in order: the account's IP, then the other
/// known IPs, all on the chosen port; then the same on every other port.
pub fn warp_candidates(account_ip: &str, port: u16) -> Vec<String> {
    let mut ips = vec![account_ip];
    ips.extend(WARP_IPS.iter().copied().filter(|ip| *ip != account_ip));
    let mut ports = vec![port];
    ports.extend(WARP_PORTS.iter().copied().filter(|p| *p != port));
    ports.iter().flat_map(|p| ips.iter().map(move |ip| format!("{ip}:{p}"))).collect()
}

/// Every user-changeable setting of a namespace, with defaults.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub tunnel: Tunnel,
    pub dns: Vec<IpAddr>,
    pub ipv6: bool,
    pub mtu: u16,
    pub warp_port: u16,
    /// tunnel=masque only: "http2" (TCP 443) or "http3" (QUIC, UDP 443).
    pub masque_mode: String,
    /// tunnel=masque only: server name usque shows (see MASQUE_SNIS).
    pub masque_sni: String,
    pub lan: bool,
    pub forward: Vec<u16>,
    pub block_incoming: bool,
    pub block_ports: Vec<u16>,
    pub block_ips: Vec<String>,
    pub upload_kbit: u32,
    pub download_kbit: u32,
    pub auto_start: bool,
    pub auto_stop: bool,
    pub watchdog: bool,
    pub watchdog_interval: u32,
    pub private_home: bool,
    pub hide: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            tunnel: Tunnel::Warp,
            dns: DNS_CLOUDFLARE.iter().map(|s| s.parse().unwrap()).collect(),
            ipv6: true,
            mtu: 1280,
            warp_port: 2408,
            masque_mode: "http2".into(),
            masque_sni: MASQUE_SNIS[0].into(),
            lan: false,
            forward: vec![],
            block_incoming: true,
            block_ports: vec![],
            block_ips: vec![],
            upload_kbit: 0,
            download_kbit: 0,
            auto_start: false,
            auto_stop: false,
            watchdog: true,
            watchdog_interval: 30,
            private_home: false,
            hide: vec![],
        }
    }
}

pub const DNS_CLOUDFLARE: [&str; 3] = ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"];
pub const DNS_PRESETS: [(&str, [&str; 3]); 4] = [
    ("Cloudflare (fast)", DNS_CLOUDFLARE),
    ("Cloudflare (blocks malware)", ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112"]),
    ("Quad9 (privacy)", ["9.9.9.9", "149.112.112.112", "2620:fe::fe"]),
    ("AdGuard (blocks ads)", ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff"]),
];

/// Keys accepted by `set`, in display order.
pub const KEYS: [&str; 20] = [
    "tunnel", "dns", "ipv6", "mtu", "warp_port", "masque_mode", "masque_sni", "lan", "forward", "block_incoming",
    "block_ports", "block_ips", "upload_kbit", "download_kbit", "auto_start", "auto_stop",
    "watchdog", "watchdog_interval", "private_home", "hide",
];

fn on_off(b: bool) -> String {
    if b { "on".into() } else { "off".into() }
}

fn join<T: ToString>(v: &[T]) -> String {
    v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")
}

fn parse_bool(k: &str, v: &str) -> Result<bool, String> {
    match v {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err(format!("{k}: use on or off")),
    }
}

fn parse_list<T>(k: &str, v: &str, f: impl Fn(&str) -> Result<T, String>) -> Result<Vec<T>, String> {
    let items: Vec<&str> = v.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if items.len() > 32 {
        return Err(format!("{k}: at most 32 items"));
    }
    items.into_iter().map(f).collect()
}

fn parse_port(k: &str, s: &str) -> Result<u16, String> {
    s.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("{k}: '{s}' is not a port (1-65535)"))
}

/// "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" → normalised text, or error.
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip, len) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: IpAddr = ip.parse().map_err(|_| format!("'{s}' is not an IP address"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match len {
        Some(l) => l.parse::<u8>().ok().filter(|l| *l <= max).ok_or_else(|| format!("'{s}': bad prefix"))?,
        None => max,
    };
    Ok((ip, len))
}

impl Settings {
    /// Every setting as "key=value", in KEYS order.
    pub fn to_pairs(&self) -> Vec<(String, String)> {
        KEYS.iter()
            .map(|k| {
                let v = match *k {
                    "tunnel" => self.tunnel.as_str().to_string(),
                    "dns" => join(&self.dns),
                    "ipv6" => on_off(self.ipv6),
                    "mtu" => self.mtu.to_string(),
                    "warp_port" => self.warp_port.to_string(),
                    "masque_mode" => self.masque_mode.clone(),
                    "masque_sni" => self.masque_sni.clone(),
                    "lan" => on_off(self.lan),
                    "forward" => join(&self.forward),
                    "block_incoming" => on_off(self.block_incoming),
                    "block_ports" => join(&self.block_ports),
                    "block_ips" => join(&self.block_ips),
                    "upload_kbit" => self.upload_kbit.to_string(),
                    "download_kbit" => self.download_kbit.to_string(),
                    "auto_start" => on_off(self.auto_start),
                    "auto_stop" => on_off(self.auto_stop),
                    "watchdog" => on_off(self.watchdog),
                    "watchdog_interval" => self.watchdog_interval.to_string(),
                    "private_home" => on_off(self.private_home),
                    "hide" => self.hide.join(","),
                    _ => unreachable!(),
                };
                (k.to_string(), v)
            })
            .collect()
    }

    /// Apply one "key=value". Checks the value; the whole set is checked
    /// again by `validate` afterwards.
    pub fn set(&mut self, pair: &str) -> Result<(), String> {
        if pair.len() > 4096 || pair.contains(['\0', '\n', '\r']) {
            return Err("setting: bad value (too long, or holds NUL/newline)".into());
        }
        let (k, v) = pair.split_once('=').ok_or_else(|| format!("'{pair}': use key=value"))?;
        let (k, v) = (k.trim(), v.trim());
        match k {
            "tunnel" => {
                self.tunnel = match v {
                    "warp" => Tunnel::Warp,
                    "masque" => Tunnel::Masque,
                    "wireguard" => Tunnel::Wireguard,
                    "none" => Tunnel::None,
                    _ => return Err("tunnel: use warp, masque, wireguard or none".into()),
                }
            }
            "dns" => {
                self.dns = parse_list(k, v, |s| s.parse::<IpAddr>().map_err(|_| format!("dns: '{s}' is not an IP")))?
            }
            "ipv6" => self.ipv6 = parse_bool(k, v)?,
            "mtu" => self.mtu = v.parse().map_err(|_| "mtu: use a number".to_string())?,
            "warp_port" => self.warp_port = parse_port(k, v)?,
            "masque_mode" => {
                if !MASQUE_MODES.contains(&v) {
                    return Err(format!("masque_mode: use {}", MASQUE_MODES.join(" or ")));
                }
                self.masque_mode = v.to_string()
            }
            "masque_sni" => {
                let v = if v.is_empty() { MASQUE_SNIS[0] } else { v };
                if !valid_host(v) {
                    return Err(format!("masque_sni: '{v}' is not a host name, e.g. {}", MASQUE_SNIS[0]));
                }
                self.masque_sni = v.to_ascii_lowercase()
            }
            "lan" => self.lan = parse_bool(k, v)?,
            "forward" => self.forward = parse_list(k, v, |s| parse_port(k, s))?,
            "block_incoming" => self.block_incoming = parse_bool(k, v)?,
            "block_ports" => self.block_ports = parse_list(k, v, |s| parse_port(k, s))?,
            "block_ips" => {
                self.block_ips = parse_list(k, v, |s| parse_cidr(s).map(|(ip, l)| format!("{ip}/{l}")))?
            }
            "upload_kbit" => self.upload_kbit = v.parse().map_err(|_| "upload_kbit: use a number".to_string())?,
            "download_kbit" => {
                self.download_kbit = v.parse().map_err(|_| "download_kbit: use a number".to_string())?
            }
            "auto_start" => self.auto_start = parse_bool(k, v)?,
            "auto_stop" => self.auto_stop = parse_bool(k, v)?,
            "watchdog" => self.watchdog = parse_bool(k, v)?,
            "watchdog_interval" => {
                self.watchdog_interval = v.parse().map_err(|_| "watchdog_interval: use a number".to_string())?
            }
            "private_home" => self.private_home = parse_bool(k, v)?,
            "hide" => {
                self.hide = parse_list(k, v, |s| {
                    if !s.starts_with('/') || s.contains("/../") || s.ends_with("/..") {
                        Err(format!("hide: '{s}' must be an absolute path"))
                    } else {
                        Ok(s.trim_end_matches('/').to_string())
                    }
                })?
            }
            _ => return Err(format!("unknown setting '{k}'. Settings: {}", KEYS.join(", "))),
        }
        Ok(())
    }

    /// Check the whole set (ranges and combinations).
    pub fn validate(&self) -> Result<(), String> {
        if self.dns.is_empty() || self.dns.len() > 3 {
            return Err("dns: give 1 to 3 servers".into());
        }
        if !self.ipv6 && self.dns.iter().all(IpAddr::is_ipv6) {
            return Err("dns: IPv6 is off, so give at least one IPv4 server".into());
        }
        let min_mtu = if self.ipv6 { 1280 } else { 576 };
        if self.mtu < min_mtu || self.mtu > 1500 {
            return Err(format!("mtu: use {min_mtu}-1500"));
        }
        if !MASQUE_MODES.contains(&self.masque_mode.as_str()) {
            return Err(format!("masque_mode: use {}", MASQUE_MODES.join(" or ")));
        }
        if !valid_host(&self.masque_sni) {
            return Err("masque_sni: not a host name".into());
        }
        if !WARP_PORTS.contains(&self.warp_port) {
            return Err(format!("warp_port: use one of {}", join(&WARP_PORTS)));
        }
        for (k, v) in [("upload_kbit", self.upload_kbit), ("download_kbit", self.download_kbit)] {
            if v != 0 && !(64..=10_000_000).contains(&v) {
                return Err(format!("{k}: 0 (no limit) or 64-10000000"));
            }
        }
        if !(10..=3600).contains(&self.watchdog_interval) {
            return Err("watchdog_interval: use 10-3600 seconds".into());
        }
        if self.hide.iter().any(|p| p.contains(',')) {
            return Err("hide: paths must not contain ','".into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Namespace {
    /// User who made it (apps and port forwards run as this user).
    pub owner_uid: u32,
    /// Small number used for the LAN link addresses (10.231.<slot>.0/30).
    pub slot: u8,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub warp: Option<WarpAccount>,
    #[serde(default)]
    pub wg: Option<WgImport>,
    /// usque config (JSON text: keys and tunnel addresses) for tunnel=masque.
    #[serde(default)]
    pub masque: Option<String>,
    /// app name -> absolute command + arguments
    #[serde(default)]
    pub apps: BTreeMap<String, Vec<String>>,
}

impl Namespace {
    /// Is the chosen tunnel ready to use (keys present)?
    pub fn tunnel_ready(&self) -> Result<(), String> {
        match self.settings.tunnel {
            Tunnel::Warp if self.warp.is_none() => Err("no WARP account yet: run ns set ... --accept-tos".into()),
            Tunnel::Masque if self.masque.is_none() => Err("no MASQUE account yet: run ns set ... --accept-tos".into()),
            Tunnel::Wireguard if self.wg.is_none() => Err("no WireGuard file imported: set wg_file=/path".into()),
            _ => Ok(()),
        }
    }
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct Config {
    #[serde(default)]
    pub namespaces: BTreeMap<String, Namespace>,
}

impl Config {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(CONFIG_FILE)
    }

    pub fn load(dir: &Path) -> Result<Config, String> {
        let p = Self::path(dir);
        match fs::read_to_string(&p) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| format!("bad config {}: {e}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", p.display())),
        }
    }

    /// Atomic save: write a 0600 temp file in the same folder, then rename.
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot chmod {}: {e}", dir.display()))?;
        let tmp = dir.join(".config.json.tmp");
        let _ = fs::remove_file(&tmp);
        let data = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        f.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&tmp, Self::path(dir)).map_err(|e| e.to_string())
    }

    pub fn ns(&self, name: &str) -> Result<&Namespace, String> {
        self.namespaces
            .get(name)
            .ok_or_else(|| format!("no namespace '{name}'. See: nsvpn-warp ns list"))
    }

    pub fn ns_mut(&mut self, name: &str) -> Result<&mut Namespace, String> {
        self.namespaces
            .get_mut(name)
            .ok_or_else(|| format!("no namespace '{name}'. See: nsvpn-warp ns list"))
    }

    /// Lowest free slot 1-250 for a new namespace.
    pub fn free_slot(&self) -> Result<u8, String> {
        (1..=250u8)
            .find(|s| !self.namespaces.values().any(|n| n.slot == *s))
            .ok_or_else(|| "too many namespaces (max 250)".into())
    }
}

/// Namespace names: 1-11 chars, a-z 0-9 and '-', starts with a letter.
/// 11 is the limit because interface names like "wgn-<name>" must fit in 15.
pub fn validate_ns_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 11
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!("bad namespace name '{name}': use 1-11 chars, a-z 0-9 and '-', start with a letter"))
    }
}

/// App names: 1-32 chars, a-z 0-9 '-' '_', starts with a letter.
pub fn validate_app_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!("bad app name '{name}': use 1-32 chars, a-z 0-9 '-' '_', start with a letter"))
    }
}

/// Command arguments must not hold NUL or newlines.
pub fn validate_args(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("no command given. Example: app add warp stremio -- stremio".into());
    }
    for a in args {
        if a.contains('\0') || a.contains('\n') || a.contains('\r') {
            return Err("command arguments must not contain NUL or newline".into());
        }
    }
    Ok(())
}

/// Turn the program name into an absolute path, searching the given PATH.
pub fn resolve_program(prog: &str, path_var: &str) -> Result<PathBuf, String> {
    let is_exec = |p: &Path| {
        fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if prog.contains('/') {
        let p = PathBuf::from(prog);
        if !p.is_absolute() {
            return Err(format!("'{prog}': use an absolute path or a program name"));
        }
        return if is_exec(&p) { Ok(p) } else { Err(format!("'{prog}' is not an executable file")) };
    }
    for dir in path_var.split(':').filter(|d| d.starts_with('/')) {
        let p = Path::new(dir).join(prog);
        if is_exec(&p) {
            return Ok(p);
        }
    }
    Err(format!("'{prog}' not found in PATH"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ns_names() {
        assert!(validate_ns_name("warp").is_ok());
        assert!(validate_ns_name("game-2").is_ok());
        assert!(validate_ns_name("abcdefghijk").is_ok());
        assert!(validate_ns_name("abcdefghijkl").is_err());
        assert!(validate_ns_name("").is_err());
        assert!(validate_ns_name("2warp").is_err());
        assert!(validate_ns_name("Warp").is_err());
        assert!(validate_ns_name("a/b").is_err());
        assert!(validate_ns_name("warp-").is_err());
        assert!(validate_ns_name("a b").is_err());
    }

    #[test]
    fn app_names() {
        assert!(validate_app_name("stremio").is_ok());
        assert!(validate_app_name("q_bit-2").is_ok());
        assert!(validate_app_name("../x").is_err());
        assert!(validate_app_name("").is_err());
    }

    #[test]
    fn args_check() {
        assert!(validate_args(&[]).is_err());
        assert!(validate_args(&["a\nb".into()]).is_err());
        assert!(validate_args(&["stremio".into(), "--x".into()]).is_ok());
    }

    #[test]
    fn resolve() {
        assert!(resolve_program("sh", "/usr/bin:/bin").unwrap().is_absolute());
        assert!(resolve_program("no-such-prog-xyz", "/usr/bin").is_err());
        assert!(resolve_program("./sh", "/usr/bin").is_err());
        assert!(resolve_program("sh", "relative/dir").is_err());
    }

    #[test]
    fn defaults_are_valid() {
        let s = Settings::default();
        s.validate().unwrap();
        assert_eq!(s.tunnel, Tunnel::Warp);
        assert!(s.watchdog && s.block_incoming && s.ipv6);
        assert_eq!(s.to_pairs().len(), KEYS.len());
    }

    #[test]
    fn set_roundtrip() {
        let mut s = Settings::default();
        for (k, v) in Settings::default().to_pairs() {
            s.set(&format!("{k}={v}")).unwrap();
        }
        assert_eq!(s, Settings::default());
        s.set("forward=11470, 8080").unwrap();
        s.set("block_ips=10.0.0.0/8,2001:db8::1").unwrap();
        s.set("hide=/home/x/Documents/").unwrap();
        assert_eq!(s.forward, vec![11470, 8080]);
        assert_eq!(s.block_ips, vec!["10.0.0.0/8", "2001:db8::1/128"]);
        assert_eq!(s.hide, vec!["/home/x/Documents"]);
        s.validate().unwrap();
    }

    #[test]
    fn set_rejects_bad() {
        let mut s = Settings::default();
        assert!(s.set("tunnel=openvpn").is_err());
        assert!(s.set("dns=1.1.1.1;rm").is_err());
        assert!(s.set("forward=0").is_err());
        assert!(s.set("forward=70000").is_err());
        assert!(s.set("block_ips=1.2.3.4/33").is_err());
        assert!(s.set("hide=relative/x").is_err());
        assert!(s.set("hide=/a/../etc").is_err());
        assert!(s.set("nope=1").is_err());
        assert!(s.set("ipv6=maybe").is_err());
        assert!(s.set("mtu=1\n").is_err());
        let mut s = Settings::default();
        s.set("mtu=1000").unwrap();
        assert!(s.validate().is_err());
        s.set("ipv6=off").unwrap();
        s.validate().unwrap();
        s.set("warp_port=1234").unwrap();
        assert!(s.validate().is_err());
        let mut s = Settings::default();
        s.set("upload_kbit=10").unwrap();
        assert!(s.validate().is_err());
        let mut s = Settings::default();
        s.set("ipv6=off").unwrap();
        s.set("dns=2606:4700:4700::1111").unwrap();
        assert!(s.validate().is_err());
    }

    #[test]
    fn slots() {
        let mut c = Config::default();
        assert_eq!(c.free_slot().unwrap(), 1);
        c.namespaces.insert(
            "a".into(),
            Namespace { owner_uid: 1000, slot: 1, settings: Settings::default(), warp: None, wg: None, masque: None, apps: BTreeMap::new() },
        );
        assert_eq!(c.free_slot().unwrap(), 2);
    }

    #[test]
    fn save_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nsvpn-warp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut c = Config::default();
        c.namespaces.insert(
            "warp".into(),
            Namespace {
                owner_uid: 1000,
                slot: 1,
                settings: Settings::default(),
                warp: None,
                wg: None,
                masque: None,
                apps: BTreeMap::from([("stremio".into(), vec!["/usr/bin/stremio".into()])]),
            },
        );
        c.save(&dir).unwrap();
        let mode = fs::metadata(Config::path(&dir)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        let back = Config::load(&dir).unwrap();
        assert_eq!(back.ns("warp").unwrap().apps["stremio"][0], "/usr/bin/stremio");
        assert_eq!(back.ns("warp").unwrap().settings, Settings::default());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn masque_sni_and_candidates() {
        let mut s = Settings::default();
        assert_eq!(s.masque_sni, "www.cloudflare.com");
        s.set("masque_sni=Example.COM").unwrap();
        assert_eq!(s.masque_sni, "example.com");
        for bad in ["a b", "-x.com", "x..com", "x.com;rm", "x/y"] {
            assert!(s.set(&format!("masque_sni={bad}")).is_err(), "{bad}");
        }
        s.set("masque_sni=").unwrap();
        assert_eq!(s.masque_sni, MASQUE_SNIS[0]);
        let c = masque_candidates("http2", "www.cloudflare.com");
        assert_eq!(c.len(), 5);
        assert_eq!(c[0], ("http2".into(), "cloudflareaccess.com".into()));
        assert_eq!(c[2], ("http3".into(), "www.cloudflare.com".into()));
        // old config without the field gets the default
        let old: Settings = serde_json::from_str(r#"{"masque_mode":"http2"}"#).unwrap();
        assert_eq!(old.masque_sni, MASQUE_SNIS[0]);
    }

    #[test]
    fn warp_endpoint_order() {
        let c = warp_candidates("162.159.192.2", 2408);
        assert_eq!(c.len(), 6 * 4);
        assert_eq!(c[0], "162.159.192.2:2408");
        assert_eq!(c[1], "162.159.192.1:2408");
        assert_eq!(c[6], "162.159.192.2:500");
        // account IP already in the list: no duplicate
        assert_eq!(warp_candidates("162.159.192.1", 500).len(), 5 * 4);
    }
}
