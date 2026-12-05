//! Diagnose and Repair.
//!
//! diagnose: tests each part in order and says which one fails:
//!   your own internet → Cloudflare's server → the tunnel client →
//!   traffic through the tunnel → DNS inside the box.
//! repair: fixes the tunnel without closing apps, step by step, and stops
//!   at the first step that brings traffic back:
//!   1. restart the tunnel (same settings)
//!   2. MASQUE: other server names (SNI), then the other mode (HTTP/2 <->
//!      HTTP/3); WARP: other server IPs
//!   3. new WARP identity (only with --accept-tos)
//!
//! A change that works is saved, so the next Start uses it.

use crate::config::{masque_candidates, warp_candidates, Config, Namespace, Tunnel};
use crate::{masque, netns};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

const OK: &str = "✔";
const BAD: &str = "✖";

/// Short reason the tunnel has no traffic, from local state only (no
/// network calls, so the window can ask for it every few seconds).
pub fn problem(ns: &str, cfg: &Namespace) -> String {
    match cfg.settings.tunnel {
        Tunnel::Masque if !masque::running(ns) => "usque stopped".into(),
        Tunnel::Masque => masque::last_error(ns).map_or("no traffic through the tunnel".into(), |e| masque::explain(&e).into()),
        Tunnel::None => String::new(),
        _ => match netns::handshake_age(ns) {
            None => "no handshake with the server".into(),
            Some(a) if a > 180 => format!("no reply from the server for {a}s"),
            Some(_) => "server answers, but no traffic passes".into(),
        },
    }
}

fn step(ok: bool, what: &str, detail: &str) -> bool {
    println!("{} {what}: {detail}", if ok { OK } else { BAD });
    ok
}

/// Does the line let a TLS link with this server name (SNI) through to
/// `addr`? An ISP that blocks by name resets it right away. The server's
/// certificate is not checked: only "reset or not" matters, no data is sent
/// besides one GET.
pub fn sni_passes(addr: &str, sni: &str) -> Result<(), String> {
    let a: SocketAddr = addr.parse().map_err(|_| format!("bad address {addr}"))?;
    let client = reqwest::blocking::Client::builder()
        .resolve(sni, a)
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| e.to_string())?;
    match client.get(format!("https://{sni}/")).send() {
        Ok(_) => Ok(()),
        Err(e) => {
            // Walk the error chain: the reset is in an inner error.
            let mut text = e.to_string();
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                text.push_str(": ");
                text.push_str(&s.to_string());
                src = s.source();
            }
            let t = text.to_ascii_lowercase();
            if t.contains("reset") || t.contains("closed") || t.contains("eof") || t.contains("timed out") {
                Err(text)
            } else {
                // TLS done but HTTP failed (e.g. odd reply): the name passed.
                Ok(())
            }
        }
    }
}

fn tcp_reach(addr: &str) -> Result<(), String> {
    let a: SocketAddr = addr.parse().map_err(|_| format!("bad address {addr}"))?;
    TcpStream::connect_timeout(&a, Duration::from_secs(5)).map(|_| ()).map_err(|e| e.to_string())
}

pub fn diagnose(ns: &str, cfg: &Namespace) -> Result<(), String> {
    println!("Diagnose '{ns}' ({} tunnel)", cfg.settings.tunnel.as_str());
    if !step(netns::is_up(ns), "namespace", if netns::is_up(ns) { "running" } else { "stopped" }) {
        return verdict("the namespace is stopped", "click Start");
    }
    if cfg.settings.tunnel == Tunnel::None {
        step(true, "tunnel", "none (offline box, no internet by design)");
        return Ok(());
    }

    // 1. Your own internet, outside the tunnel.
    let own = netns::real_ip().is_some();
    step(own, "your internet", if own { "works" } else { "no answer from cloudflare.com" });

    // 2 + 3. Server and tunnel client.
    let mut server_ok = true;
    let mut client_ok = true;
    let mut sni_ok = true;
    match cfg.settings.tunnel {
        Tunnel::Masque => {
            let running = masque::running(ns);
            client_ok = step(running, "usque (tunnel client)", if running { "running" } else { "not running" });
            if let Some(ep) = cfg.masque.as_deref().and_then(masque::endpoint) {
                let r = tcp_reach(&ep);
                server_ok = step(r.is_ok(), "Cloudflare server", &match &r {
                    Ok(()) => format!("{ep} answers"),
                    Err(e) => format!("{ep} does not answer ({e})"),
                });
                if server_ok {
                    let sni = &cfg.settings.masque_sni;
                    let r = sni_passes(&ep, sni);
                    sni_ok = step(r.is_ok(), "server name (SNI)", &match &r {
                        Ok(()) => format!("{sni} passes"),
                        Err(_) => format!("{sni} is cut (your ISP blocks this name)"),
                    });
                }
            }
            if running {
                if let Some(e) = masque::last_error(ns) {
                    println!("  last usque error: {}", e.split_once(" PKT ").map_or(e.as_str(), |(_, r)| r).trim());
                }
            }
        }
        _ => {
            let age = netns::handshake_age(ns);
            server_ok = step(age.is_some_and(|a| a <= 180), "server handshake", &match age {
                None => "none yet".to_string(),
                Some(a) => format!("{a}s ago"),
            });
        }
    }

    // 4. Traffic through the tunnel (no DNS).
    let traffic = netns::traffic_ok(ns);
    step(traffic, "traffic through tunnel", if traffic { "1.1.1.1 answers" } else { "nothing gets through" });

    // 5. DNS inside the box.
    let dns = traffic
        && netns::cmd("ip", &["netns", "exec", &netns::netns_name(ns), "timeout", "6", "getent", "ahostsv4", "www.cloudflare.com"]).is_ok();
    if traffic {
        step(dns, "DNS inside", if dns { "names resolve" } else { "DNS servers do not answer" });
    }

    if !own {
        return verdict("your PC has no internet (not a tunnel problem)", "check the cable, Wi-Fi or router");
    }
    if !client_ok {
        return verdict("usque stopped", "click Repair");
    }
    if !server_ok && cfg.settings.tunnel == Tunnel::Masque {
        return verdict("Cloudflare's server is not reachable from your line", "click Repair (tries the other mode), or wait and retry");
    }
    if !sni_ok && !traffic {
        return verdict(
            "your ISP cuts links that use this server name (SNI)",
            "click Repair (tries other names), or Settings → Server name",
        );
    }
    if !traffic {
        let why = problem(ns, cfg);
        let fix = if cfg.settings.tunnel == Tunnel::Wireguard {
            "click Repair; if it stays down, the problem is your WireGuard server"
        } else {
            "click Repair (restart, other mode/server, then new identity)"
        };
        return verdict(&why, fix);
    }
    if !dns {
        return verdict("the DNS servers do not answer", "Settings → DNS: pick another one, then Restart");
    }
    println!("→ No problem found. The tunnel works.");
    Ok(())
}

fn verdict(problem: &str, fix: &str) -> Result<(), String> {
    println!("→ Problem: {problem}");
    println!("→ Fix: {fix}");
    Err(problem.to_string())
}

/// Wait time for traffic after each repair step.
const SETTLE: u64 = 15;

pub fn repair(dir: &Path, ns: &str, accept_tos: bool) -> Result<(), String> {
    let cfg = Config::load(dir)?;
    let n = cfg.ns(ns)?.clone();
    if n.settings.tunnel == Tunnel::None {
        return Err(format!("'{ns}' has no tunnel (tunnel none): nothing to repair"));
    }
    if !netns::is_up(ns) {
        println!("[start] '{ns}' was stopped: starting it");
        netns::up(ns, &n)?;
        if netns::wait_traffic(ns, SETTLE) {
            return fixed("started");
        }
    } else if netns::traffic_ok(ns) {
        println!("Traffic already passes. Nothing to repair.");
        return Ok(());
    }

    // 1. Restart the tunnel with the same settings.
    println!("[1/3] restart the tunnel");
    let r = match n.settings.tunnel {
        Tunnel::Masque => netns::reattach_masque(ns, &n),
        _ => netns::load_keys(ns, &n, None),
    };
    match r {
        Ok(()) if netns::wait_traffic(ns, SETTLE) => return fixed("restarted"),
        Ok(()) => println!("  still no traffic"),
        Err(e) => println!("  failed: {e}"),
    }

    // 2. Other MASQUE mode, or other WARP server IPs.
    match (n.settings.tunnel, n.warp.as_ref()) {
        (Tunnel::Masque, _) => {
            println!("[2/3] try other server names and modes");
            for (mode, sni) in masque_candidates(&n.settings.masque_mode, &n.settings.masque_sni) {
                let mut alt = n.clone();
                alt.settings.masque_mode = mode;
                alt.settings.masque_sni = sni;
                println!("  {} with name {}", alt.settings.masque_mode, alt.settings.masque_sni);
                match netns::reattach_masque(ns, &alt) {
                    Ok(()) if netns::wait_traffic(ns, 10) => {
                        save_masque(dir, ns, &alt);
                        return fixed(&format!(
                            "now using {} with name {} (saved)",
                            alt.settings.masque_mode, alt.settings.masque_sni
                        ));
                    }
                    Ok(()) => println!("    still no traffic"),
                    Err(e) => println!("    failed: {e}"),
                }
            }
            // Back to the saved settings before the next step.
            let _ = netns::reattach_masque(ns, &n);
        }
        (Tunnel::Warp, Some(acc)) => {
            println!("[2/3] try other WARP servers");
            let cands = warp_candidates(netns::warp_ip(acc), n.settings.warp_port);
            for ep in cands.iter().skip(1).take(5) {
                println!("  server {ep}");
                if netns::set_warp_endpoint(ns, &n, ep).is_ok() && netns::wait_traffic(ns, 8) {
                    crate::watchdog::remember_endpoint(dir, ns, ep);
                    return fixed(&format!("server {ep} works (saved)"));
                }
            }
            let _ = netns::load_keys(ns, &n, None);
        }
        _ => println!("[2/3] skipped (own WireGuard file)"),
    }

    // 3. New identity.
    if matches!(n.settings.tunnel, Tunnel::Warp | Tunnel::Masque) {
        if accept_tos {
            println!("[3/3] new WARP identity");
            match crate::renew(dir, ns, true) {
                Ok(()) if netns::wait_traffic(ns, SETTLE) => return fixed("new identity works"),
                Ok(()) => println!("  still no traffic"),
                Err(e) => println!("  failed: {e}"),
            }
        } else {
            println!("[3/3] skipped: a new identity needs --accept-tos");
        }
    }

    println!("→ Repair could not bring traffic back.");
    println!("→ Run Diagnose to see which part fails. If it is the ISP or Cloudflare, wait and try again later.");
    Err("repair did not help".into())
}

fn fixed(how: &str) -> Result<(), String> {
    println!("→ Fixed: {how}. Traffic passes again.");
    Ok(())
}

/// Save a MASQUE mode + server name that worked, also as the running
/// settings, so the window does not show "settings changed".
pub fn save_masque(dir: &Path, ns: &str, alt: &Namespace) {
    let (mode, sni) = (&alt.settings.masque_mode, &alt.settings.masque_sni);
    let Ok(mut cfg) = Config::load(dir) else { return };
    let Ok(n) = cfg.ns_mut(ns) else { return };
    if n.settings.masque_mode == *mode && n.settings.masque_sni == *sni {
        return;
    }
    n.settings.masque_mode = mode.clone();
    n.settings.masque_sni = sni.clone();
    match cfg.save(dir) {
        Ok(()) => {
            if let Some(mut a) = netns::applied(ns) {
                a.masque_mode = mode.clone();
                a.masque_sni = sni.clone();
                netns::save_applied(ns, &a);
            }
            println!("{ns}: saved working MASQUE {mode} with name {sni}");
        }
        Err(e) => println!("{ns}: could not save MASQUE settings: {e}"),
    }
}
