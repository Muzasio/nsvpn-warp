//! Watchdog service (systemd unit nsvpn-warp.service, hidden command
//! `watchdog-run`). At start it brings up namespaces with auto_start. Then,
//! every few seconds, for each namespace that is up:
//!
//! - watchdog on: no WireGuard handshake for 3 min → 1st try: re-send;
//!   2nd+: WARP tries the next server IP, then the next port; 3rd: desktop
//!   pop-up "tunnel down" (and another when it is back). A WARP server IP
//!   that brings it back is saved, so the next Start uses it
//! - tunnel=masque: usque not running, or no traffic passes (real test to
//!   1.1.1.1 through the tunnel) → 1st try: restart usque; then the next
//!   server name (SNI) / mode. A name + mode that brings it back is saved
//! - auto_stop on: had apps, now empty for 30 s → take it down
//!
//! Apps are never killed by the watchdog; with no tunnel they get no
//! internet, so nothing leaks while it repairs.

use crate::config::{masque_candidates, warp_candidates, Config, Tunnel, CONFIG_DIR};
use crate::netns;
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const UNIT: &str = "nsvpn-warp.service";
const TICK: Duration = Duration::from_secs(5);
const DEAD_AFTER: u64 = 180;
const GRACE: Duration = Duration::from_secs(90);
const EMPTY_STOP: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Watch {
    seen_up: Option<Instant>,
    next_check: Option<Instant>,
    fails: u32,
    ep_idx: usize,
    /// WARP endpoint the last repair switched to.
    trying: Option<String>,
    /// MASQUE settings (mode + server name) the last repair switched to.
    trying_masque: Option<crate::config::Namespace>,
    notified: bool,
    had_apps: bool,
    empty_since: Option<Instant>,
}

pub fn serve() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("the watchdog runs as a root service".into());
    }
    println!("nsvpn-warp watchdog started");
    let dir = Path::new(CONFIG_DIR);
    if let Ok(cfg) = Config::load(dir) {
        for (name, n) in &cfg.namespaces {
            if n.settings.auto_start && !netns::is_up(name) {
                match netns::up(name, n) {
                    Ok(()) => println!("{name}: auto-started"),
                    Err(e) => println!("{name}: auto-start failed: {e}"),
                }
            }
        }
    }
    let mut state: HashMap<String, Watch> = HashMap::new();
    loop {
        std::thread::sleep(TICK);
        reap_children();
        let Ok(cfg) = Config::load(dir) else { continue };
        state.retain(|k, _| cfg.namespaces.contains_key(k));
        for (name, n) in &cfg.namespaces {
            let w = state.entry(name.clone()).or_default();
            if !netns::is_up(name) {
                *w = Watch::default();
                continue;
            }
            let now = Instant::now();
            let seen = *w.seen_up.get_or_insert(now);

            // auto-stop
            if n.settings.auto_stop {
                if !netns::pids(name).is_empty() {
                    w.had_apps = true;
                    w.empty_since = None;
                } else if w.had_apps {
                    let since = *w.empty_since.get_or_insert(now);
                    if now.duration_since(since) >= EMPTY_STOP {
                        match netns::down(name, false) {
                            Ok(()) => println!("{name}: auto-stopped (last app closed)"),
                            Err(e) => println!("{name}: auto-stop failed: {e}"),
                        }
                        *w = Watch::default();
                        continue;
                    }
                }
            }

            // watchdog
            if !n.settings.watchdog || n.settings.tunnel == Tunnel::None {
                continue;
            }
            if w.next_check.is_some_and(|t| now < t) || now.duration_since(seen) < GRACE {
                continue;
            }
            w.next_check = Some(now + Duration::from_secs(n.settings.watchdog_interval as u64));
            let healthy = match n.settings.tunnel {
                Tunnel::Masque => netns::masque_ok(name) && netns::traffic_ok(name),
                _ => netns::handshake_age(name).is_some_and(|a| a <= DEAD_AFTER),
            };
            if healthy {
                if w.fails > 0 {
                    println!("{name}: tunnel back");
                    if let Some(ep) = w.trying.take() {
                        remember_endpoint(dir, name, &ep);
                    }
                    if let Some(alt) = w.trying_masque.take() {
                        crate::doctor::save_masque(dir, name, &alt);
                    }
                    // The saved server is now first in the list.
                    w.ep_idx = 0;
                    if w.notified {
                        notify(n.owner_uid, &format!("{name}: tunnel is back"), "Apps have internet again.");
                    }
                }
                w.fails = 0;
                w.notified = false;
                continue;
            }
            w.fails += 1;
            let res = match (n.settings.tunnel, n.warp.as_ref()) {
                // MASQUE: usque died, or it runs but nothing passes (it
                // can loop on "connection reset" forever). Restart it; every
                // 2nd try with the other mode.
                (Tunnel::Masque, _) => {
                    let mut c = n.clone();
                    let cands = masque_candidates(&n.settings.masque_mode, &n.settings.masque_sni);
                    if w.fails >= 2 {
                        let (m, sni) = cands[(w.fails as usize - 2) % cands.len()].clone();
                        c.settings.masque_mode = m;
                        c.settings.masque_sni = sni;
                        w.trying_masque = Some(c.clone());
                    } else {
                        w.trying_masque = None;
                    }
                    let what = format!("restart usque ({}, name {})", c.settings.masque_mode, c.settings.masque_sni);
                    netns::reattach_masque(name, &c).map(|()| what)
                }
                // WARP: only change the endpoint; keeps a live session.
                // 1st try: same server again; then the next IP/port.
                (Tunnel::Warp, Some(acc)) => {
                    let cands = warp_candidates(netns::warp_ip(acc), n.settings.warp_port);
                    if w.fails >= 2 {
                        w.ep_idx = (w.ep_idx + 1) % cands.len();
                    }
                    let ep = cands[w.ep_idx].clone();
                    let r = netns::set_warp_endpoint(name, n, &ep);
                    w.trying = Some(ep.clone());
                    r.map(|()| format!("try server {ep}"))
                }
                // Own WireGuard file: reload it (resolves host names again).
                _ => netns::load_keys(name, n, None).map(|()| "reload keys".to_string()),
            };
            match res {
                Ok(what) => println!("{name}: tunnel down, attempt {}: {what}", w.fails),
                Err(e) => println!("{name}: repair failed: {e}"),
            }
            if w.fails >= 3 && !w.notified {
                notify(
                    n.owner_uid,
                    &format!("{name}: tunnel down"),
                    "The watchdog is trying to reconnect. Apps inside have no internet (no leak).",
                );
                w.notified = true;
            }
        }
    }
}

/// Collect exited children (usque started here and stopped later by the
/// window), so they don't stay as zombies.
fn reap_children() {
    // SAFETY: waitpid(-1, WNOHANG) only collects children that have exited.
    while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
}

/// Save a WARP server IP that worked, so the next Start uses it.
/// The port stays the user's `warp_port` setting.
pub fn remember_endpoint(dir: &Path, name: &str, ep: &str) {
    let Ok(mut cfg) = Config::load(dir) else { return };
    let Ok(n) = cfg.ns_mut(name) else { return };
    let Some(acc) = n.warp.as_mut() else { return };
    if netns::warp_ip(acc) == ep.rsplit_once(':').map_or(ep, |(ip, _)| ip) {
        return;
    }
    acc.endpoint = ep.to_string();
    match cfg.save(dir) {
        Ok(()) => println!("{name}: saved working WARP server {ep}"),
        Err(e) => println!("{name}: could not save WARP server: {e}"),
    }
}

/// Desktop pop-up for the namespace owner (runs notify-send as that user).
fn notify(uid: u32, title: &str, body: &str) {
    let Ok((uid, gid, name, home)) = netns::user_by_uid(uid) else { return };
    let _ = Command::new("setpriv")
        .args(["--reuid", &uid.to_string(), "--regid", &gid.to_string(), "--init-groups", "--"])
        .args(["notify-send", "-a", "nsvpn-warp", "-i", "network-vpn", title, body])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("USER", name)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path=/run/user/{uid}/bus"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// "on", "off" or "not installed".
pub fn service_state() -> &'static str {
    let installed = ["/etc/systemd/system", "/usr/lib/systemd/system"]
        .iter()
        .any(|d| Path::new(d).join(UNIT).exists());
    if !installed {
        return "not installed";
    }
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", UNIT])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if active { "on" } else { "off" }
}

pub fn set_service(on: bool) -> Result<(), String> {
    if service_state() == "not installed" {
        return Err(format!(
            "the watchdog service is not installed. Install it:\n  sudo install -m 644 data/{UNIT} /etc/systemd/system/\n  sudo systemctl daemon-reload"
        ));
    }
    let args: &[&str] = if on { &["enable", "--now", UNIT] } else { &["disable", "--now", UNIT] };
    netns::cmd("systemctl", args)?;
    println!("Watchdog {}.", if on { "on (also starts at boot)" } else { "off" });
    Ok(())
}
