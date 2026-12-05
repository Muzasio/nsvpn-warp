//! Root helper for the window. The window starts it once with pkexec (one
//! password prompt), then sends one JSON line per command on stdin:
//!   ["up","warp"]
//! and gets one JSON line back:
//!   {"ok":true,"out":"...","err":""}
//! Each command runs as a fresh child of this binary, so it goes through the
//! same checks as the command line. It ends when the window closes stdin,
//! or after IDLE without a real action (the window then shows "Unlock").

use crate::config::Config;
use crate::netns;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The helper (root) quits after this long without a button click.
pub const IDLE: Duration = Duration::from_secs(600);

const ALLOWED: [&str; 11] = [
    "ns", "app", "up", "down", "status", "check", "diagnose", "repair", "run", "state", "watchdog",
];
const ROOT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub fn serve() -> Result<(), String> {
    let uid = std::env::var("PKEXEC_UID")
        .ok()
        .filter(|u| u.parse::<u32>().map(|n| n != 0).unwrap_or(false))
        .ok_or("the helper is started by the window (pkexec), not by hand")?;
    let exe = crate::trust::trusted_exe()?;
    let mut started: Vec<Child> = vec![];
    let mut stdout = std::io::stdout();

    // Read stdin on a thread so the main loop can time out.
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut last_action = Instant::now();
    loop {
        let left = IDLE.saturating_sub(last_action.elapsed());
        let line = match rx.recv_timeout(left) {
            Ok(l) => l,
            // Idle too long, or the window closed: drop root.
            Err(_) => break,
        };
        // Reap apps that have quit.
        started.retain_mut(|c| matches!(c.try_wait(), Ok(None)));

        let reply = match parse(&line) {
            Err(e) => json!({"ok": false, "out": "", "err": e}),
            Ok(args) => {
                // The window's 5-second "state" polls don't count as activity.
                if args[0] != "state" {
                    last_action = Instant::now();
                }
                let mut c = Command::new(&exe);
                c.args(&args)
                    .env_clear()
                    .env("PATH", ROOT_PATH)
                    .env("SUDO_UID", &uid)
                    .stdin(Stdio::null());
                if args[0] == "run" {
                    // The app replaces the child; don't wait for it.
                    // stderr is not piped: nobody would read it, and a full
                    // pipe would freeze the app.
                    match c.stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
                        Ok(child) => {
                            started.push(child);
                            json!({"ok": true, "out": format!("Started {}.", args[2]), "err": ""})
                        }
                        Err(e) => json!({"ok": false, "out": "", "err": e.to_string()}),
                    }
                } else {
                    match c.output() {
                        Ok(o) => json!({
                            "ok": o.status.success(),
                            "out": String::from_utf8_lossy(&o.stdout),
                            "err": String::from_utf8_lossy(&o.stderr),
                        }),
                        Err(e) => json!({"ok": false, "out": "", "err": e.to_string()}),
                    }
                }
            }
        };
        writeln!(stdout, "{reply}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A request must be a JSON list of plain strings, starting with an allowed
/// command. "run" needs at least <ns> <app>.
fn parse(line: &str) -> Result<Vec<String>, String> {
    let v: Value = serde_json::from_str(line).map_err(|_| "bad request")?;
    let arr = v.as_array().ok_or("bad request")?;
    let args: Vec<String> = arr
        .iter()
        .map(|x| x.as_str().map(str::to_owned).ok_or("bad request"))
        .collect::<Result<_, _>>()?;
    match args.first() {
        Some(a) if ALLOWED.contains(&a.as_str()) => {}
        _ => return Err("command not allowed".into()),
    }
    if args[0] == "run" && args.len() < 3 {
        return Err("run needs <ns> <app>".into());
    }
    if args.iter().any(|a| a.len() > 4096 || a.contains('\0')) {
        return Err("bad argument".into());
    }
    Ok(args)
}

/// State of every namespace for the window. No keys or tokens.
pub fn state_json(cfg: &Config) -> String {
    let list: Vec<Value> = cfg
        .namespaces
        .iter()
        .map(|(name, ns)| {
            let up = netns::is_up(name);
            // MASQUE has no WireGuard handshake: report "fresh" while usque
            // runs, so the window shows Connected / Connecting the same way.
            let age = if ns.settings.tunnel == crate::config::Tunnel::Masque {
                netns::masque_ok(name).then_some(0)
            } else {
                netns::handshake_age(name)
            };
            // Real traffic test (cached ~20 s): "Connected" only if data passes.
            let tunnel = ns.settings.tunnel != crate::config::Tunnel::None;
            let traffic = (up && tunnel).then(|| netns::traffic_cached(name, 20));
            let problem = (traffic == Some(false)).then(|| crate::doctor::problem(name, ns));
            json!({
                "name": name,
                "up": up,
                "handshake_age": age,
                "traffic": traffic,
                "problem": problem,
                "pids": netns::pids(name).len(),
                "has_warp": ns.warp.is_some(),
                "has_masque": ns.masque.is_some(),
                "has_wg": ns.wg.is_some(),
                "changed": up && netns::applied(name).is_some_and(|a| a != ns.settings),
                "settings": ns.settings.to_pairs().into_iter().collect::<std::collections::BTreeMap<_, _>>(),
                "apps": ns.apps.iter().map(|(a, cmd)| json!({"name": a, "cmd": cmd.join(" ")})).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "namespaces": list, "watchdog": crate::watchdog::service_state() }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        assert!(parse(r#"["up","warp"]"#).is_ok());
        assert!(parse(r#"["helper"]"#).is_err());
        assert!(parse(r#"["gui"]"#).is_err());
        assert!(parse(r#"["run","warp"]"#).is_err());
        assert!(parse(r#"["up",1]"#).is_err());
        assert!(parse(r#"{"a":1}"#).is_err());
        assert!(parse("not json").is_err());
        assert!(parse("[]").is_err());
    }
}
