//! LAN access: a veth cable between the main system and the namespace, so
//! apps inside can reach home devices (router, TV, NAS). Only private LAN
//! ranges go over it; the internet still goes only through the tunnel.
//!
//! Main side vh-<ns> = 10.231.<slot>.1/30, namespace side vn-<ns> = .2/30.
//! The main system forwards and masquerades only that traffic. One shared
//! nftables table "ip nsvpn_warp" is rebuilt from scratch on every change.

use crate::netns::{cmd, cmd_stdin, is_up, netns_name, veth_host, veth_ns, RUN_DIR};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

const TABLE: &str = "nsvpn_warp";
/// Interfaces that are never treated as the home LAN.
const SKIP_PREFIX: [&str; 9] = ["vh-", "vn-", "wg", "docker", "br-", "virbr", "veth", "tun", "lo"];

fn host_ip(slot: u8) -> String {
    format!("10.231.{slot}.1")
}
fn ns_ip(slot: u8) -> String {
    format!("10.231.{slot}.2")
}

fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let ours = o[0] == 10 && o[1] == 231;
    ip.is_private() && !ours
}

/// Directly connected private IPv4 networks of the main system:
/// [(cidr, device)] from `ip -4 route show scope link`.
pub fn lan_routes() -> Vec<(String, String)> {
    let out = cmd("ip", &["-4", "route", "show", "scope", "link"]).unwrap_or_default();
    parse_routes(&out)
}

fn parse_routes(out: &str) -> Vec<(String, String)> {
    let mut v = vec![];
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(dst) = f.first() else { continue };
        let Some(dev) = f.iter().position(|w| *w == "dev").and_then(|i| f.get(i + 1)) else { continue };
        if SKIP_PREFIX.iter().any(|p| dev.starts_with(p)) {
            continue;
        }
        let Some((ip, len)) = dst.split_once('/') else { continue };
        let (Ok(ip), Ok(len)) = (ip.parse::<Ipv4Addr>(), len.parse::<u8>()) else { continue };
        if (8..=30).contains(&len) && is_private(ip) && dev.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            v.push((format!("{ip}/{len}"), dev.to_string()));
        }
    }
    v
}

/// Make the veth cable and the routes for LAN ranges inside the namespace.
pub fn add_link(ns: &str, slot: u8) -> Result<(), String> {
    let (h, i, n) = (veth_host(ns), veth_ns(ns), netns_name(ns));
    let _ = cmd("ip", &["link", "del", &h]);
    cmd("ip", &["link", "add", &h, "type", "veth", "peer", "name", &i, "netns", &n])?;
    cmd("ip", &["addr", "add", &format!("{}/30", host_ip(slot)), "dev", &h])?;
    cmd("ip", &["link", "set", &h, "up"])?;
    cmd("ip", &["-n", &n, "addr", "add", &format!("{}/30", ns_ip(slot)), "dev", &i])?;
    cmd("ip", &["-n", &n, "link", "set", &i, "up"])?;
    cmd("sysctl", &["-qw", &format!("net.ipv4.conf.{h}.forwarding=1")])?;
    let routes = lan_routes();
    if routes.is_empty() {
        eprintln!("warning: no home LAN found (no private network on this PC)");
    }
    for (cidr, _) in &routes {
        cmd("ip", &["-n", &n, "route", "replace", cidr, "via", &host_ip(slot), "dev", &i])?;
    }
    Ok(())
}

/// Active LAN namespaces: (ns, slot), found from the live veth links.
fn active() -> Vec<(String, u8)> {
    let cfg = crate::config::Config::load(Path::new(crate::config::CONFIG_DIR)).unwrap_or_default();
    cfg.namespaces
        .iter()
        .filter(|(name, _)| is_up(name) && Path::new("/sys/class/net").join(veth_host(name)).exists())
        .map(|(name, n)| (name.clone(), n.slot))
        .collect()
}

/// sysctl key; a '.' in a device name (VLAN like eth0.10) is written as '/'.
fn fwd_key(dev: &str) -> String {
    format!("net.ipv4.conf.{}.forwarding", dev.replace('.', "/"))
}

fn orig_path(dev: &str) -> std::path::PathBuf {
    Path::new(RUN_DIR).join(format!("lan-{dev}.orig"))
}

/// Rebuild the main-system rules for all active LAN namespaces, and turn
/// forwarding on the LAN devices on/off (restoring the old value at the end).
pub fn sync() -> Result<(), String> {
    crate::netns::run_dir()?;
    let act = active();
    let routes = lan_routes();
    let mut devs: Vec<String> = routes.iter().map(|(_, d)| d.clone()).collect();
    devs.sort();
    devs.dedup();

    // Forwarding on LAN devices: remember the old value the first time.
    let mut guarded = vec![];
    for dev in &devs {
        let p = orig_path(dev);
        if !act.is_empty() {
            if !p.exists() {
                let old = cmd("sysctl", &["-n", &fwd_key(dev)]).unwrap_or_default().trim().to_string();
                let _ = fs::write(&p, &old);
                if old == "0" {
                    cmd("sysctl", &["-qw", &format!("{}=1", fwd_key(dev))])?;
                }
            }
            if fs::read_to_string(&p).unwrap_or_default().trim() == "0" {
                guarded.push(dev.clone());
            }
        }
    }
    // Nothing active: restore every device we changed.
    if act.is_empty() {
        if let Ok(rd) = fs::read_dir(RUN_DIR) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if let Some(dev) = name.strip_prefix("lan-").and_then(|s| s.strip_suffix(".orig")) {
                    let old = fs::read_to_string(e.path()).unwrap_or_default().trim().to_string();
                    if old == "0" || old == "1" {
                        let _ = cmd("sysctl", &["-qw", &format!("{}={old}", fwd_key(dev))]);
                    }
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        let _ = cmd("nft", &["delete", "table", "ip", TABLE]);
        return Ok(());
    }
    let lans: Vec<String> = routes.iter().map(|(c, _)| c.clone()).collect();
    cmd_stdin("nft", &["-f", "-"], &host_rules(&act, &lans, &devs, &guarded))
}

/// Main-system rules. Built only from checked names, slots and parsed CIDRs.
fn host_rules(act: &[(String, u8)], lans: &[String], devs: &[String], guarded: &[String]) -> String {
    let set = |v: &[String]| v.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(", ");
    let mut r = format!("table ip {TABLE}\ndelete table ip {TABLE}\ntable ip {TABLE} {{\n");
    r.push_str("  chain lan_forward {\n    type filter hook forward priority -10; policy accept;\n");
    for (ns, _) in act {
        let h = veth_host(ns);
        if lans.is_empty() {
            r.push_str(&format!("    iifname \"{h}\" drop\n"));
        } else {
            r.push_str(&format!("    iifname \"{h}\" ip daddr {{ {} }} accept\n", lans.join(", ")));
            r.push_str(&format!("    iifname \"{h}\" drop\n"));
        }
        r.push_str(&format!("    oifname \"{h}\" ct state established,related accept\n"));
        r.push_str(&format!("    oifname \"{h}\" drop\n"));
    }
    // Devices we switched forwarding on for: forward nothing else from them.
    for d in guarded {
        r.push_str(&format!("    iifname \"{d}\" oifname != \"vh-*\" drop\n"));
    }
    r.push_str("  }\n  chain lan_nat {\n    type nat hook postrouting priority 100; policy accept;\n");
    if !devs.is_empty() {
        for (_, slot) in act {
            r.push_str(&format!("    ip saddr {} oifname {{ {} }} masquerade\n", ns_ip(*slot), set(devs)));
        }
    }
    r.push_str("  }\n}\n");
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_parse() {
        let out = "192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.50\n\
                   172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n\
                   10.231.1.0/30 dev vh-warp proto kernel scope link\n\
                   8.8.8.0/24 dev eth0 scope link\n\
                   10.0.0.0/8 dev eth1 scope link\n";
        let r = parse_routes(out);
        assert_eq!(r, vec![("192.168.1.0/24".into(), "wlan0".into()), ("10.0.0.0/8".into(), "eth1".into())]);
    }

    #[test]
    fn rules_text() {
        let r = host_rules(&[("warp".into(), 3)], &["192.168.1.0/24".into()], &["wlan0".into()], &["wlan0".into()]);
        assert!(r.contains("iifname \"vh-warp\" ip daddr { 192.168.1.0/24 } accept"));
        assert!(r.contains("iifname \"vh-warp\" drop"));
        assert!(r.contains("ip saddr 10.231.3.2 oifname { \"wlan0\" } masquerade"));
        assert!(r.contains("iifname \"wlan0\" oifname != \"vh-*\" drop"));
        if let Ok(dir) = std::env::var("NSVPN_DUMP") {
            std::fs::write(format!("{dir}/host.nft"), r).unwrap();
        }
    }
}
