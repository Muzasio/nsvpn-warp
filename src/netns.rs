//! Build, remove and inspect a namespace, and start apps inside it.
//! Every outside tool is called with an argument list (no shell).
//!
//! Layout (wireguard.com/netns): the WireGuard interface is made in the main
//! system and then moved into the namespace. Its encrypted UDP socket stays in
//! the main system; inside the box it is the only way out (kill switch).

use crate::config::{Namespace, Settings, Tunnel, WarpAccount};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const RUN_DIR: &str = "/run/nsvpn-warp";
const USER_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/var/lib/flatpak/exports/bin";

/// Session variables a GUI app needs. Everything else is dropped.
pub const ENV_KEEP: [&str; 11] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "QT_QPA_PLATFORM",
    "LANG",
    "LC_ALL",
    "TERM",
    "COLORTERM",
];

pub fn netns_name(ns: &str) -> String {
    format!("nsvpn-{ns}")
}
pub fn iface_name(ns: &str) -> String {
    format!("wgn-{ns}")
}
pub fn veth_host(ns: &str) -> String {
    format!("vh-{ns}")
}
pub fn veth_ns(ns: &str) -> String {
    format!("vn-{ns}")
}
fn netns_path(ns: &str) -> PathBuf {
    Path::new("/run/netns").join(netns_name(ns))
}
fn etc_dir(ns: &str) -> PathBuf {
    Path::new("/etc/netns").join(netns_name(ns))
}
fn applied_path(ns: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{ns}.applied"))
}
pub fn forward_pid_path(ns: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{ns}.forward.pid"))
}

pub fn is_up(ns: &str) -> bool {
    netns_path(ns).exists()
}

pub fn run_dir() -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(RUN_DIR)
        .map_err(|e| format!("cannot create {RUN_DIR}: {e}"))
}

pub fn cmd(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {prog}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{prog} {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Run a command and feed `input` on stdin (keys never touch a file).
pub fn cmd_stdin(prog: &str, args: &[&str], input: &str) -> Result<(), String> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {prog}: {e}"))?;
    child.stdin.take().ok_or("no stdin")?.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{prog} {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn ns_cmd(ns: &str, args: &[&str]) -> Result<String, String> {
    let n = netns_name(ns);
    let mut full = vec!["netns", "exec", n.as_str()];
    full.extend_from_slice(args);
    cmd("ip", &full)
}

// ---------- tunnel keys ----------

pub fn warp_conf(w: &WarpAccount, endpoint: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {}\nPersistentKeepalive = 25\n",
        w.private_key, w.peer_public_key, endpoint
    )
}

/// WARP server IP with the chosen port.
pub fn warp_endpoint(w: &WarpAccount, port: u16) -> String {
    format!("{}:{port}", warp_ip(w))
}

/// Load the tunnel keys into the interface (also used to reconnect).
pub fn load_keys(ns: &str, cfg: &Namespace, warp_port: Option<u16>) -> Result<(), String> {
    let text = match cfg.settings.tunnel {
        Tunnel::Warp => {
            let w = cfg.warp.as_ref().ok_or("no WARP account")?;
            warp_conf(w, &warp_endpoint(w, warp_port.unwrap_or(cfg.settings.warp_port)))
        }
        Tunnel::Wireguard => crate::wgfile::resolve_endpoints(&cfg.wg.as_ref().ok_or("no WireGuard file")?.setconf)?,
        Tunnel::Masque | Tunnel::None => return Ok(()),
    };
    let n = netns_name(ns);
    cmd_stdin("ip", &["netns", "exec", &n, "wg", "setconf", &iface_name(ns), "/dev/stdin"], &text)
}

/// The account's WARP server IP (without the port).
pub fn warp_ip(w: &WarpAccount) -> &str {
    w.endpoint.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(&w.endpoint)
}

/// Gentle repair: point the WARP peer at an endpoint ("ip:port") without
/// rewriting the config, so a working session is not wiped.
pub fn set_warp_endpoint(ns: &str, cfg: &Namespace, ep: &str) -> Result<(), String> {
    let w = cfg.warp.as_ref().ok_or("no WARP account")?;
    ns_cmd(ns, &["wg", "set", &iface_name(ns), "peer", &w.peer_public_key, "endpoint", ep]).map(|_| ())
}

/// Tunnel addresses for the namespace's tunnel type.
fn addresses(cfg: &Namespace) -> Vec<String> {
    match cfg.settings.tunnel {
        Tunnel::Warp => cfg
            .warp
            .as_ref()
            .map(|w| vec![format!("{}/32", w.address_v4), format!("{}/128", w.address_v6)])
            .unwrap_or_default(),
        Tunnel::Masque => cfg
            .masque
            .as_deref()
            .and_then(|c| crate::masque::addresses(c).ok())
            .map(|(a, b)| vec![a, b])
            .unwrap_or_default(),
        Tunnel::Wireguard => cfg.wg.as_ref().map(|w| w.addresses.clone()).unwrap_or_default(),
        Tunnel::None => vec![],
    }
}

// ---------- up ----------

pub fn up(ns: &str, cfg: &Namespace) -> Result<(), String> {
    if is_up(ns) {
        println!("'{ns}' is already up.");
        return Ok(());
    }
    cfg.tunnel_ready()?;
    cfg.settings.validate()?;
    run_dir()?;
    let res = build(ns, cfg);
    if let Err(e) = &res {
        eprintln!("error: {e}\nRolling back.");
        let _ = teardown(ns);
        let _ = crate::lan::sync();
    }
    res
}

fn build(ns: &str, cfg: &Namespace) -> Result<(), String> {
    let s = &cfg.settings;
    let n = netns_name(ns);
    println!("[1/8] make namespace {n}");
    cmd("ip", &["netns", "add", &n])?;
    cmd("ip", &["-n", &n, "link", "set", "lo", "up"])?;
    if !s.ipv6 {
        ns_cmd(ns, &["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"])?;
        ns_cmd(ns, &["sysctl", "-qw", "net.ipv6.conf.default.disable_ipv6=1"])?;
    }

    if s.tunnel != Tunnel::None {
        let i = iface_name(ns);
        if s.tunnel == Tunnel::Masque {
            println!("[2/8] start usque (MASQUE {}) and move {i} into {n}", s.masque_mode);
            crate::masque::start(ns, cfg)?;
            cmd("ip", &["link", "set", &i, "netns", &n])?;
            println!("[3/8] keys: held by usque");
        } else {
            println!("[2/8] make {i} and move it into {n}");
            cmd("ip", &["link", "add", &i, "type", "wireguard"])?;
            if let Err(e) = cmd("ip", &["link", "set", &i, "netns", &n]) {
                let _ = cmd("ip", &["link", "del", &i]);
                return Err(e);
            }
            println!("[3/8] load {} keys", s.tunnel.as_str());
            load_keys(ns, cfg, None)?;
        }
        println!("[4/8] addresses and routes");
        set_routes(ns, cfg)?;
    } else {
        println!("[2-4/8] tunnel 'none': no internet in this namespace");
    }

    println!("[5/8] DNS and nsswitch");
    write_etc(ns, s)?;
    println!("[6/8] firewall");
    cmd_stdin("ip", &["netns", "exec", &n, "nft", "-f", "-"], &firewall_rules(ns, s))?;
    println!("[7/8] speed limits, LAN, port forwards");
    if s.tunnel != Tunnel::None {
        shaping(ns, s)?;
    }
    if s.lan {
        crate::lan::add_link(ns, cfg.slot)?;
        crate::lan::sync()?;
    }
    if !s.forward.is_empty() {
        crate::forward::spawn(ns)?;
    }
    save_applied(ns, s);
    println!("[8/8] '{ns}' is up. Check it with: nsvpn-warp check {ns}");
    Ok(())
}

/// Tunnel interface up, its addresses, and the default routes through it.
fn set_routes(ns: &str, cfg: &Namespace) -> Result<(), String> {
    let s = &cfg.settings;
    let (n, i) = (netns_name(ns), iface_name(ns));
    let mtu = s.mtu.to_string();
    cmd("ip", &["-n", &n, "link", "set", &i, "mtu", &mtu, "up"])?;
    let mut v6 = false;
    for a in addresses(cfg) {
        let is6 = a.contains(':');
        if is6 && !s.ipv6 {
            continue;
        }
        let fam = if is6 { "-6" } else { "-4" };
        cmd("ip", &["-n", &n, fam, "addr", "replace", &a, "dev", &i])?;
        v6 |= is6;
    }
    cmd("ip", &["-n", &n, "-4", "route", "replace", "default", "dev", &i])?;
    if s.ipv6 {
        if v6 {
            cmd("ip", &["-n", &n, "-6", "route", "replace", "default", "dev", &i])?;
        } else {
            // No v6 address in the tunnel: turn IPv6 off so it can't leak.
            ns_cmd(ns, &["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"])?;
        }
    }
    Ok(())
}

/// MASQUE tunnel healthy: usque runs and its device is in the namespace.
pub fn masque_ok(ns: &str) -> bool {
    is_up(ns)
        && crate::masque::running(ns)
        && cmd("ip", &["-n", &netns_name(ns), "link", "show", &iface_name(ns)]).is_ok()
}

/// Restart usque and put its new device back into the running namespace
/// (watchdog repair, new identity). Apps keep running.
pub fn reattach_masque(ns: &str, cfg: &Namespace) -> Result<(), String> {
    crate::masque::start(ns, cfg)?;
    cmd("ip", &["link", "set", &iface_name(ns), "netns", &netns_name(ns)])?;
    set_routes(ns, cfg)?;
    shaping(ns, &cfg.settings)
}

/// /etc/netns/<n>/ files are bind-mounted over /etc by `ip netns exec`.
/// nsswitch: drop the "resolve" module so lookups don't go to
/// systemd-resolved in the main system (DNS leak). Same fix as pvpn.
fn write_etc(ns: &str, s: &Settings) -> Result<(), String> {
    let dir = etc_dir(ns);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    write_file(&dir.join("resolv.conf"), &resolv_conf(s))?;
    let host = fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    write_file(&dir.join("nsswitch.conf"), &fix_nsswitch(&host))
}

fn resolv_conf(s: &Settings) -> String {
    s.dns
        .iter()
        .filter(|ip| s.ipv6 || ip.is_ipv4())
        .take(3)
        .map(|d| format!("nameserver {d}\n"))
        .collect()
}

fn fix_nsswitch(src: &str) -> String {
    let mut out = String::new();
    let mut saw_hosts = false;
    for line in src.lines() {
        if line.trim_start().starts_with("hosts:") {
            out.push_str("hosts: files myhostname dns\n");
            saw_hosts = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !saw_hosts {
        out.push_str("hosts: files myhostname dns\n");
    }
    out
}

fn write_file(p: &Path, data: &str) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(p)
        .map_err(|e| format!("cannot write {}: {e}", p.display()))?;
    f.write_all(data.as_bytes()).map_err(|e| e.to_string())
}

/// nftables rules inside the namespace. Built only from checked numbers and
/// parsed IP addresses, so no outside text reaches nft.
pub fn firewall_rules(ns: &str, s: &Settings) -> String {
    let mut r = String::from("table inet nsvpn\ndelete table inet nsvpn\ntable inet nsvpn {\n");
    let policy = if s.block_incoming { "drop" } else { "accept" };
    r.push_str(&format!("  chain in {{\n    type filter hook input priority 0; policy {policy};\n"));
    r.push_str("    iif lo accept\n    ct state established,related accept\n");
    r.push_str("    meta l4proto { icmp, ipv6-icmp } accept\n");
    if s.lan {
        // LAN access works both ways (e.g. a TV casting to the app).
        r.push_str(&format!("    iifname \"{}\" accept\n", veth_ns(ns)));
    }
    r.push_str("  }\n");
    r.push_str("  chain out {\n    type filter hook output priority 0; policy accept;\n");
    if !s.block_ports.is_empty() {
        let p = s.block_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        r.push_str(&format!("    tcp dport {{ {p} }} drop\n    udp dport {{ {p} }} drop\n"));
    }
    let (v4, v6): (Vec<&String>, Vec<&String>) = s.block_ips.iter().partition(|c| !c.contains(':'));
    if !v4.is_empty() {
        r.push_str(&format!("    ip daddr {{ {} }} drop\n", join_refs(&v4)));
    }
    if !v6.is_empty() {
        r.push_str(&format!("    ip6 daddr {{ {} }} drop\n", join_refs(&v6)));
    }
    r.push_str("  }\n}\n");
    r
}

fn join_refs(v: &[&String]) -> String {
    v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
}

/// Upload: CAKE (fallback tbf) on the tunnel's way out.
/// Download: policing on the tunnel's way in.
fn shaping(ns: &str, s: &Settings) -> Result<(), String> {
    let n = netns_name(ns);
    let i = iface_name(ns);
    if s.upload_kbit > 0 {
        let rate = format!("{}kbit", s.upload_kbit);
        let cake = cmd("ip", &["netns", "exec", &n, "tc", "qdisc", "replace", "dev", &i, "root", "cake", "bandwidth", &rate]);
        if cake.is_err() {
            cmd("ip", &["netns", "exec", &n, "tc", "qdisc", "replace", "dev", &i, "root", "tbf", "rate", &rate, "burst", "32kbit", "latency", "400ms"])?;
        }
    }
    if s.download_kbit > 0 {
        let rate = format!("{}kbit", s.download_kbit);
        let burst = format!("{}k", (s.download_kbit / 8).clamp(16, 1024));
        cmd("ip", &["netns", "exec", &n, "tc", "qdisc", "replace", "dev", &i, "ingress"])?;
        cmd("ip", &["netns", "exec", &n, "tc", "filter", "replace", "dev", &i, "parent", "ffff:", "prio", "1", "matchall", "action", "police", "rate", &rate, "burst", &burst, "drop"])?;
    }
    Ok(())
}

/// Swap in new keys and addresses on a running tunnel (new WARP identity).
/// Apps keep running; their connections restart on the new IP.
pub fn refresh_tunnel(ns: &str, cfg: &Namespace) -> Result<(), String> {
    if cfg.settings.tunnel == Tunnel::Masque {
        return reattach_masque(ns, cfg);
    }
    let (n, i) = (netns_name(ns), iface_name(ns));
    cmd("ip", &["-n", &n, "addr", "flush", "dev", &i])?;
    load_keys(ns, cfg, None)?;
    let mut v6 = false;
    for a in addresses(cfg) {
        let is6 = a.contains(':');
        if is6 && !cfg.settings.ipv6 {
            continue;
        }
        cmd("ip", &["-n", &n, if is6 { "-6" } else { "-4" }, "addr", "add", &a, "dev", &i])?;
        v6 |= is6;
    }
    cmd("ip", &["-n", &n, "-4", "route", "replace", "default", "dev", &i])?;
    if v6 {
        cmd("ip", &["-n", &n, "-6", "route", "replace", "default", "dev", &i])?;
    }
    Ok(())
}

// ---------- applied settings ----------

pub fn save_applied(ns: &str, s: &Settings) {
    if let Ok(j) = serde_json::to_string(s) {
        let _ = write_file(&applied_path(ns), &j);
    }
}

/// Settings the running namespace was built with (None if down).
pub fn applied(ns: &str) -> Option<Settings> {
    fs::read_to_string(applied_path(ns)).ok().and_then(|s| serde_json::from_str(&s).ok())
}

// ---------- traffic probe ----------

fn probe_path(ns: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{ns}.probe"))
}

/// Real traffic test: can the box reach 1.1.1.1 through its tunnel?
/// No DNS needed. Ping first; plain HTTP to the same IP if ICMP is blocked.
/// The result is saved, so the window can reuse it (see `traffic_cached`).
pub fn traffic_ok(ns: &str) -> bool {
    if !is_up(ns) {
        return false;
    }
    let ok = ns_cmd(ns, &["ping", "-c1", "-W2", "-q", "1.1.1.1"]).is_ok()
        || ns_cmd(ns, &["curl", "-s", "-o", "/dev/null", "--connect-timeout", "3", "--max-time", "4", "http://1.1.1.1/cdn-cgi/trace"])
            .is_ok();
    let _ = write_file(&probe_path(ns), &format!("{} {}", now(), u8::from(ok)));
    ok
}

/// Last probe result if it is at most `max_age` seconds old, else a new probe.
pub fn traffic_cached(ns: &str, max_age: u64) -> bool {
    let last = fs::read_to_string(probe_path(ns)).ok().and_then(|s| {
        let (t, ok) = s.trim().split_once(' ')?;
        Some((t.parse::<u64>().ok()?, ok == "1"))
    });
    match last {
        Some((t, ok)) if now().saturating_sub(t) <= max_age => ok,
        _ => traffic_ok(ns),
    }
}

/// Wait up to `secs` for traffic to pass (after a restart or new key).
pub fn wait_traffic(ns: &str, secs: u64) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        if traffic_ok(ns) {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

// ---------- down ----------

/// Process IDs still running inside the namespace.
pub fn pids(ns: &str) -> Vec<i32> {
    if !is_up(ns) {
        return vec![];
    }
    cmd("ip", &["netns", "pids", &netns_name(ns)])
        .map(|s| s.split_whitespace().filter_map(|p| p.parse().ok()).collect())
        .unwrap_or_default()
}

/// Remove the namespace. Refuses while apps run inside unless `force`,
/// which asks them to close (SIGTERM) first.
pub fn down(ns: &str, force: bool) -> Result<(), String> {
    if !is_up(ns) {
        crate::forward::stop(ns);
        println!("'{ns}' is already down.");
        return Ok(());
    }
    let p = pids(ns);
    if !p.is_empty() {
        if !force {
            return Err(format!(
                "{} process(es) still run in '{ns}'. Close them, or use: nsvpn-warp down {ns} --force",
                p.len()
            ));
        }
        for pid in &p {
            // SAFETY: plain kill(2) on a pid we just listed.
            unsafe { libc::kill(*pid, libc::SIGTERM) };
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    teardown(ns)?;
    crate::lan::sync()?;
    println!("'{ns}' is down.");
    Ok(())
}

fn teardown(ns: &str) -> Result<(), String> {
    crate::forward::stop(ns);
    crate::masque::stop(ns);
    let mut err = None;
    if is_up(ns) {
        // Deleting the namespace also deletes the interfaces in it
        // (WireGuard and the LAN veth, whose other end goes with it).
        if let Err(e) = cmd("ip", &["netns", "del", &netns_name(ns)]) {
            err = Some(e);
        }
    }
    let _ = cmd("ip", &["link", "del", &veth_host(ns)]);
    let d = etc_dir(ns);
    if d.exists() {
        if let Err(e) = fs::remove_dir_all(&d) {
            err.get_or_insert(format!("cannot remove {}: {e}", d.display()));
        }
    }
    let _ = fs::remove_file(applied_path(ns));
    let _ = fs::remove_file(probe_path(ns));
    err.map_or(Ok(()), Err)
}

// ---------- status ----------

/// Seconds since the last WireGuard handshake, or None if there was none.
pub fn handshake_age(ns: &str) -> Option<u64> {
    if !is_up(ns) {
        return None;
    }
    let hs = ns_cmd(ns, &["wg", "show", &iface_name(ns), "latest-handshakes"])
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|t| t.parse::<u64>().ok()))
        .unwrap_or(0);
    if hs == 0 {
        return None;
    }
    Some(now().saturating_sub(hs))
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One line of status for a namespace.
pub fn status_line(ns: &str, cfg: &Namespace) -> String {
    if !is_up(ns) {
        return format!("{ns:<12} down");
    }
    let tunnel = if cfg.settings.tunnel == Tunnel::None {
        "offline box (tunnel none)".to_string()
    } else if cfg.settings.tunnel == Tunnel::Masque {
        if masque_ok(ns) && traffic_cached(ns, 20) {
            format!("masque tunnel ok ({})", cfg.settings.masque_mode)
        } else if masque_ok(ns) {
            format!("NO TRAFFIC: usque runs but nothing passes ({})", cfg.settings.masque_mode)
        } else {
            "MASQUE DOWN: usque is not running".to_string()
        }
    } else {
        match handshake_age(ns) {
            None => "no handshake yet".to_string(),
            Some(age) if age > 180 => format!("STALE: last handshake {age}s ago"),
            Some(age) => format!("tunnel ok (handshake {age}s ago)"),
        }
    };
    let changed = if applied(ns).is_some_and(|a| a != cfg.settings) {
        " [settings changed: Stop/Start to apply]"
    } else {
        ""
    };
    format!("{ns:<12} up    {tunnel}, {} process(es){changed}", pids(ns).len())
}

// ---------- start apps ----------

/// The user who called sudo/pkexec: (uid, gid, name, home). Root is refused.
pub fn calling_user() -> Result<(u32, u32, String, String), String> {
    let uid: u32 = std::env::var("SUDO_UID")
        .or_else(|_| std::env::var("PKEXEC_UID"))
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or("run this as your normal user (it calls sudo itself), not as root")?;
    user_by_uid(uid)
}

pub fn user_by_uid(uid: u32) -> Result<(u32, u32, String, String), String> {
    if uid == 0 {
        return Err("apps are never started as root".into());
    }
    let passwd = fs::read_to_string("/etc/passwd").map_err(|e| e.to_string())?;
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 6 && f[2].parse::<u32>().ok() == Some(uid) {
            let gid = f[3].parse().map_err(|_| "bad gid in /etc/passwd")?;
            return Ok((uid, gid, f[0].to_string(), f[5].to_string()));
        }
    }
    Err(format!("uid {uid} not found in /etc/passwd"))
}

/// Parse "KEY=VALUE" pairs given with --env. Only ENV_KEEP keys pass.
pub fn clean_env(pairs: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = vec![];
    for p in pairs {
        let (k, v) = p.split_once('=').ok_or_else(|| format!("bad --env '{p}'"))?;
        if !ENV_KEEP.contains(&k) {
            return Err(format!("--env {k} is not allowed"));
        }
        if v.len() > 4096 || v.contains(['\0', '\n', '\r']) {
            return Err(format!("--env {k}: bad value"));
        }
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

/// Command that runs `argv` inside the namespace as the calling user:
/// ip netns exec <n> nsvpn-warp launch <ns> <uid> -- argv
/// `launch` adds the private-home / hide mounts, drops root, then execs.
fn user_command(ns: &str, argv: &[String], env: &[(String, String)]) -> Result<Command, String> {
    let (uid, _gid, name, home) = calling_user()?;
    let exe = crate::trust::trusted_exe()?;
    let mut c = Command::new("ip");
    c.args(["netns", "exec", &netns_name(ns)])
        .arg(exe)
        .args(["launch", ns, &uid.to_string(), "--"])
        .args(argv)
        .env_clear()
        .env("PATH", USER_PATH)
        .env("HOME", &home)
        .env("USER", &name)
        .env("LOGNAME", &name)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus"))
        .current_dir("/");
    for (k, v) in env {
        c.env(k, v);
    }
    Ok(c)
}

/// Start an app inside the namespace. Replaces this process (exec).
pub fn run_app(ns: &str, argv: &[String], env: &[(String, String)]) -> Result<(), String> {
    let err = user_command(ns, argv, env)?.exec();
    Err(format!("cannot start {}: {err}", argv[0]))
}

/// Ask Cloudflare's trace page from inside the box, as the calling user.
pub fn check(ns: &str, cfg: &Namespace) -> Result<(), String> {
    let argv: Vec<String> = ["curl", "-sS", "--max-time", "15", "https://www.cloudflare.com/cdn-cgi/trace"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let out = user_command(ns, &argv, &[])?
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if cfg.settings.tunnel == Tunnel::None {
        return if out.status.success() {
            Err(format!("'{ns}' should be offline but reached the internet"))
        } else {
            println!("OK: '{ns}' has no internet (tunnel none).");
            Ok(())
        };
    }
    if !out.status.success() {
        return Err(format!("no internet inside '{ns}': {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap_or("?").to_string();
    let warp = get("warp");
    let inside_ip = get("ip");
    let real_ip = real_ip().unwrap_or_else(|| "?".into());
    println!("warp          : {warp}");
    println!("ip sites see  : {inside_ip}");
    println!("your real ip  : {real_ip}");
    println!("server        : {} (Cloudflare data centre)", get("colo"));
    println!("location      : {}", get("loc"));
    if inside_ip != "?" && inside_ip == real_ip {
        return Err(format!("'{ns}' shows your REAL IP: the tunnel is not hiding it"));
    }
    if real_ip != "?" {
        println!("hidden        : yes (sites see {inside_ip}, not {real_ip})");
    }
    match cfg.settings.tunnel {
        Tunnel::Warp | Tunnel::Masque if warp == "on" || warp == "plus" => {
            println!("OK: traffic in '{ns}' goes through WARP.");
            Ok(())
        }
        Tunnel::Warp | Tunnel::Masque => Err(format!("traffic in '{ns}' is NOT going through WARP")),
        _ => {
            println!("OK: '{ns}' reaches the internet through your WireGuard tunnel.");
            Ok(())
        }
    }
}

/// The PC's normal public IP (outside any namespace), asked as the calling
/// user from Cloudflare's trace page. Shown only on the user's own screen.
pub fn real_ip() -> Option<String> {
    let (uid, gid, name, home) = calling_user().ok()?;
    let out = Command::new("setpriv")
        .args(["--reuid", &uid.to_string(), "--regid", &gid.to_string(), "--init-groups", "--"])
        .args(["curl", "-sS", "--max-time", "10", "https://www.cloudflare.com/cdn-cgi/trace"])
        .env_clear()
        .env("PATH", USER_PATH)
        .env("HOME", home)
        .env("USER", name)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| l.strip_prefix("ip="))
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_fit_kernel_limit() {
        // IFNAMSIZ is 16 including the NUL byte.
        for f in [iface_name, veth_host, veth_ns] {
            assert!(f("abcdefghijk").len() <= 15);
        }
        assert_eq!(netns_name("warp"), "nsvpn-warp");
    }

    #[test]
    fn nsswitch_fix() {
        let src = "passwd: files\nhosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n";
        let out = fix_nsswitch(src);
        assert!(out.contains("hosts: files myhostname dns\n"));
        assert!(!out.contains("resolve"));
        assert!(out.starts_with("passwd: files\n"));
        assert!(fix_nsswitch("").contains("hosts: files myhostname dns"));
    }

    #[test]
    fn env_filter() {
        assert!(clean_env(&["WAYLAND_DISPLAY=wayland-0".into()]).is_ok());
        assert!(clean_env(&["LD_PRELOAD=/x.so".into()]).is_err());
        assert!(clean_env(&["PATH=/tmp".into()]).is_err());
        assert!(clean_env(&["DISPLAY=:0\nX".into()]).is_err());
        assert!(clean_env(&["DISPLAY".into()]).is_err());
    }

    fn acc() -> WarpAccount {
        WarpAccount {
            id: String::new(),
            token: String::new(),
            private_key: "PRIV".into(),
            peer_public_key: "PUB".into(),
            endpoint: "162.159.192.1:2408".into(),
            address_v4: String::new(),
            address_v6: String::new(),
        }
    }

    #[test]
    fn conf_text() {
        let c = warp_conf(&acc(), "162.159.192.1:500");
        assert!(c.contains("PrivateKey = PRIV\n"));
        assert!(c.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
        assert!(c.contains("Endpoint = 162.159.192.1:500\n"));
        assert_eq!(warp_endpoint(&acc(), 4500), "162.159.192.1:4500");
    }

    #[test]
    fn dns_file() {
        let mut s = Settings::default();
        assert_eq!(resolv_conf(&s).lines().count(), 3);
        s.ipv6 = false;
        assert!(!resolv_conf(&s).contains(':'));
    }

    #[test]
    fn firewall_text() {
        let mut s = Settings::default();
        let r = firewall_rules("warp", &s);
        assert!(r.contains("policy drop;"));
        assert!(!r.contains("dport"));
        s.block_incoming = false;
        s.block_ports = vec![25, 6881];
        s.block_ips = vec!["10.0.0.0/8".into(), "2001:db8::/32".into()];
        let r = firewall_rules("warp", &s);
        assert!(r.contains("policy accept;"));
        assert!(r.contains("tcp dport { 25, 6881 } drop"));
        assert!(r.contains("ip daddr { 10.0.0.0/8 } drop"));
        assert!(r.contains("ip6 daddr { 2001:db8::/32 } drop"));
        assert!(!r.contains("vn-warp"));
        s.lan = true;
        assert!(firewall_rules("warp", &s).contains("iifname \"vn-warp\" accept"));
        if let Ok(dir) = std::env::var("NSVPN_DUMP") {
            std::fs::write(format!("{dir}/ns.nft"), firewall_rules("warp", &s)).unwrap();
        }
    }
}
