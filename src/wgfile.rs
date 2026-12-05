//! Import a wg-quick style .conf file (Proton, Mullvad, ...).
//! Only plain WireGuard keys are kept. wg-quick extras are dropped on
//! purpose; PreUp/PostUp/PreDown/PostDown would run shell commands as root.

use crate::config::{parse_cidr, WgImport};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const IFACE_KEYS: [&str; 3] = ["PrivateKey", "ListenPort", "FwMark"];
const PEER_KEYS: [&str; 5] = ["PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"];
const IGNORED: [&str; 9] = ["DNS", "MTU", "Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig", "Address"];

/// Read the file as root, but only if the calling user owns it. So this can't
/// be used to read files the user could not read anyway.
pub fn import_file(path: &str, owner_uid: u32) -> Result<WgImport, String> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err("wg_file: use an absolute path".into());
    }
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("wg_file: {e}"))?;
    if !m.is_file() {
        return Err("wg_file: not a regular file (symlinks are not followed)".into());
    }
    if m.uid() != owner_uid {
        return Err("wg_file: the file must belong to you".into());
    }
    if m.len() > 64 * 1024 {
        return Err("wg_file: file too big".into());
    }
    let text = std::fs::read_to_string(p).map_err(|e| format!("wg_file: {e}"))?;
    parse(&text)
}

pub fn parse(text: &str) -> Result<WgImport, String> {
    let mut out = String::new();
    let mut addresses = vec![];
    let mut section = "";
    let (mut have_key, mut peers) = (false, 0);
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match line {
                "[Interface]" => "i",
                "[Peer]" => {
                    peers += 1;
                    "p"
                }
                _ => return Err(format!("wg_file line {}: unknown section", n + 1)),
            };
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim()))
            .ok_or_else(|| format!("wg_file line {}: expected Key = Value", n + 1))?;
        if v.is_empty() || v.len() > 1024 {
            return Err(format!("wg_file line {}: bad value", n + 1));
        }
        match section {
            "i" if k == "Address" => {
                for a in v.split(',').map(str::trim) {
                    let (ip, len) = parse_cidr(a).map_err(|e| format!("wg_file Address: {e}"))?;
                    addresses.push(format!("{ip}/{len}"));
                }
            }
            "i" if IFACE_KEYS.contains(&k) => {
                have_key |= k == "PrivateKey";
                out.push_str(&format!("{k} = {v}\n"));
            }
            "p" if PEER_KEYS.contains(&k) => out.push_str(&format!("{k} = {v}\n")),
            _ if IGNORED.contains(&k) => {}
            "" => return Err(format!("wg_file line {}: key outside a section", n + 1)),
            _ => return Err(format!("wg_file line {}: unknown key '{k}'", n + 1)),
        }
    }
    if !have_key {
        return Err("wg_file: no PrivateKey in [Interface]".into());
    }
    if peers == 0 {
        return Err("wg_file: no [Peer]".into());
    }
    if addresses.is_empty() {
        return Err("wg_file: no Address in [Interface]".into());
    }
    Ok(WgImport { setconf: out, addresses })
}

/// `wg setconf` runs inside the namespace, where DNS does not work yet.
/// So turn every Endpoint host name into an IP first (in the main system).
pub fn resolve_endpoints(setconf: &str) -> Result<String, String> {
    let mut out = String::new();
    for line in setconf.lines() {
        if let Some(v) = line.strip_prefix("Endpoint = ") {
            out.push_str(&format!("Endpoint = {}\n", resolve_one(v)?));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

fn resolve_one(ep: &str) -> Result<String, String> {
    if ep.parse::<SocketAddr>().is_ok() {
        return Ok(ep.to_string());
    }
    let (host, port) = ep.rsplit_once(':').ok_or_else(|| format!("Endpoint '{ep}': no port"))?;
    let port: u16 = port.parse().map_err(|_| format!("Endpoint '{ep}': bad port"))?;
    if host.parse::<IpAddr>().is_ok() {
        return Ok(ep.to_string());
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Endpoint '{host}': cannot resolve: {e}"))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| a.to_string())
        .ok_or_else(|| format!("Endpoint '{host}': no address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "[Interface]\n# Key for test\nPrivateKey = AAAA\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 10.2.0.1\nPostUp = rm -rf /\n\n[Peer]\nPublicKey = BBBB\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.10:51820\n";

    #[test]
    fn keeps_only_wireguard_keys() {
        let w = parse(SAMPLE).unwrap();
        assert_eq!(w.addresses, vec!["10.2.0.2/32", "fd00::2/128"]);
        assert!(w.setconf.contains("PrivateKey = AAAA\n"));
        assert!(w.setconf.contains("Endpoint = 192.0.2.10:51820\n"));
        assert!(!w.setconf.contains("PostUp"));
        assert!(!w.setconf.contains("DNS"));
        assert!(!w.setconf.contains("Address"));
    }

    #[test]
    fn rejects_bad_files() {
        assert!(parse("[Peer]\nPublicKey = B\n").is_err());
        assert!(parse("[Interface]\nPrivateKey = A\nAddress = 10.0.0.2/32\n").is_err());
        assert!(parse("[Interface]\nPrivateKey = A\n[Peer]\nPublicKey = B\n").is_err());
        assert!(parse("PrivateKey = A\n").is_err());
        assert!(parse("[Interface]\nPrivateKey = A\nAddress = 10.0.0.2/32\nEvil = x\n[Peer]\nPublicKey = B\n").is_err());
        assert!(parse("[Foo]\n").is_err());
    }

    #[test]
    fn ip_endpoints_unchanged() {
        assert_eq!(resolve_one("192.0.2.1:51820").unwrap(), "192.0.2.1:51820");
        assert_eq!(resolve_one("[2001:db8::1]:51820").unwrap(), "[2001:db8::1]:51820");
        assert!(resolve_one("192.0.2.1").is_err());
    }
}
