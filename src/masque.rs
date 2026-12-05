//! WARP over MASQUE through usque (open-source WARP MASQUE client).
//! MASQUE carries the tunnel inside HTTP/2 (TCP 443) or HTTP/3 (UDP 443), so
//! it looks like normal HTTPS on lines that throttle WireGuard.
//!
//! Layout, same idea as WireGuard: usque runs in the main system (its
//! connection to Cloudflare stays there) and makes a TUN device; that device
//! is moved into the namespace, where it is the only way out. If usque stops,
//! the device disappears and apps inside have no internet (no leak).
//!
//! Least privilege: usque runs as "nobody" with only CAP_NET_ADMIN (needed to
//! make the TUN device), never as root. Its config is copied to a private
//! folder owned by nobody while it runs.

use crate::config::Namespace;
use crate::netns::{iface_name, run_dir, RUN_DIR};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const NOBODY: u32 = 65534;

fn work_dir(ns: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{ns}.masque"))
}
fn pid_path(ns: &str) -> PathBuf {
    Path::new(RUN_DIR).join(format!("{ns}.usque.pid"))
}
fn log_path(ns: &str) -> PathBuf {
    work_dir(ns).join("usque.log")
}

/// RUN_DIR must be passable (not listable) by nobody to reach its folder.
fn prepare_run_dir() -> Result<(), String> {
    run_dir()?;
    fs::set_permissions(RUN_DIR, fs::Permissions::from_mode(0o711)).map_err(|e| format!("cannot chmod {RUN_DIR}: {e}"))
}

/// Fresh 0700 folder owned by nobody.
fn private_dir(p: &Path) -> Result<(), String> {
    let _ = fs::remove_dir_all(p);
    fs::DirBuilder::new().mode(0o700).create(p).map_err(|e| format!("cannot create {}: {e}", p.display()))?;
    std::os::unix::fs::chown(p, Some(NOBODY), Some(NOBODY)).map_err(|e| format!("cannot chown {}: {e}", p.display()))
}

/// usque as nobody. `net_admin`: keep only CAP_NET_ADMIN (TUN device).
fn as_nobody(usque: &Path, net_admin: bool) -> Command {
    let mut c = Command::new("setpriv");
    c.args(["--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs"]);
    if net_admin {
        c.args(["--inh-caps=-all,+net_admin", "--ambient-caps=-all,+net_admin", "--bounding-set=-all,+net_admin"]);
    } else {
        c.args(["--inh-caps=-all", "--bounding-set=-all"]);
    }
    c.arg("--").arg(usque).env_clear().env("PATH", "/usr/bin:/bin").current_dir("/");
    c
}

/// Tunnel addresses from a usque config: ("v4/32", "v6/128").
pub fn addresses(conf: &str) -> Result<(String, String), String> {
    let v: Value = serde_json::from_str(conf).map_err(|e| format!("bad MASQUE config: {e}"))?;
    let get = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let v4: std::net::Ipv4Addr = get("ipv4").parse().map_err(|_| "MASQUE config has no IPv4 address")?;
    let v6: std::net::Ipv6Addr = get("ipv6").parse().map_err(|_| "MASQUE config has no IPv6 address")?;
    if get("private_key").is_empty() {
        return Err("MASQUE config has no key".into());
    }
    Ok((format!("{v4}/32"), format!("{v6}/128")))
}

/// Cloudflare server usque dials ("ip:443"), from its config.
pub fn endpoint(conf: &str) -> Option<String> {
    let v: Value = serde_json::from_str(conf).ok()?;
    let ip: std::net::Ipv4Addr = v.get("endpoint_v4")?.as_str()?.parse().ok()?;
    Some(format!("{ip}:443"))
}

/// Last error line in usque's log, if any (newest first).
pub fn last_error(ns: &str) -> Option<String> {
    let text = fs::read_to_string(log_path(ns)).ok()?;
    text.lines()
        .rev()
        .find(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("fail") || l.contains("error")
        })
        .map(str::to_owned)
}

/// Plain-English reason for a usque error line.
pub fn explain(err: &str) -> &'static str {
    let e = err.to_ascii_lowercase();
    if e.contains("reset by peer") {
        "the link to Cloudflare is cut right after it opens (connection reset: your ISP or Cloudflare)"
    } else if e.contains("timeout") || e.contains("timed out") || e.contains("deadline") {
        "Cloudflare's server does not answer (timeout)"
    } else if e.contains("no route") || e.contains("unreachable") {
        "no route to Cloudflare's server (your internet or ISP)"
    } else if e.contains("401") || e.contains("403") || e.contains("unauthorized") || e.contains("forbidden") {
        "Cloudflare rejects this WARP account"
    } else if e.contains("refused") {
        "Cloudflare's server refuses the connection"
    } else {
        "usque cannot open the tunnel"
    }
}

/// Register a new free WARP device with a MASQUE key (usque register).
/// Returns usque's config as text, to keep in the root-only config.
pub fn register() -> Result<String, String> {
    let usque = crate::trust::trusted_program("usque")?;
    prepare_run_dir()?;
    let dir = Path::new(RUN_DIR).join(format!("register-{}", std::process::id()));
    private_dir(&dir)?;
    let conf = dir.join("config.json");
    let out = as_nobody(&usque, false)
        .arg("-c")
        .arg(&conf)
        .args(["register", "--accept-tos"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run usque: {e}"));
    let text = fs::read_to_string(&conf);
    let _ = fs::remove_dir_all(&dir);
    let out = out?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("MASQUE registration failed: {}", last_lines(&err, 3)));
    }
    let text = text.map_err(|e| format!("usque saved no config: {e}"))?;
    addresses(&text)?;
    Ok(text)
}

/// Start usque for this namespace and wait for its TUN device to appear in
/// the main system (the caller moves it into the namespace).
pub fn start(ns: &str, cfg: &Namespace) -> Result<(), String> {
    stop(ns);
    let usque = crate::trust::trusted_program("usque")?;
    let text = cfg.masque.as_deref().ok_or("no MASQUE account")?;
    addresses(text)?;
    prepare_run_dir()?;
    let dir = work_dir(ns);
    private_dir(&dir)?;
    let conf = dir.join("config.json");
    write_owned(&conf, text)?;
    let log = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(log_path(ns))
        .map_err(|e| format!("cannot open usque log: {e}"))?;

    let i = iface_name(ns);
    let mtu = cfg.settings.mtu.to_string();
    let mut c = as_nobody(&usque, true);
    let sni = &cfg.settings.masque_sni;
    c.arg("-c").arg(&conf).args(["nativetun", "--no-iproute2", "-n", &i, "--always-reconnect", "-m", &mtu, "-s", sni]);
    if cfg.settings.masque_mode == "http2" {
        c.arg("--http2");
    }
    c.stdin(Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log);
    // SAFETY: setsid() is async-signal-safe; detaches from our session so
    // usque keeps running after this command exits.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = c.spawn().map_err(|e| format!("cannot start usque: {e}"))?;
    fs::write(pid_path(ns), child.id().to_string()).map_err(|e| e.to_string())?;

    for _ in 0..40 {
        if Path::new("/sys/class/net").join(&i).exists() {
            return Ok(());
        }
        if let Ok(Some(st)) = child.try_wait() {
            let _ = fs::remove_file(pid_path(ns));
            return Err(format!("usque stopped ({st}): {}", log_tail(ns, 3)));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    stop(ns);
    Err(format!("usque made no TUN device in 10 s: {}", log_tail(ns, 3)))
}

/// Write a 0600 file owned by nobody.
fn write_owned(p: &Path, data: &str) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| format!("cannot write {}: {e}", p.display()))?;
    f.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    std::os::unix::fs::chown(p, Some(NOBODY), Some(NOBODY)).map_err(|e| format!("cannot chown {}: {e}", p.display()))
}

/// Our usque pid, if it is still running (checks its command line).
fn live_pid(ns: &str) -> Option<i32> {
    let pid: i32 = fs::read_to_string(pid_path(ns)).ok()?.trim().parse().ok()?;
    // Reap it if we are its parent and it has exited (no zombies).
    // SAFETY: waitpid with WNOHANG on a pid; ECHILD if not our child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let state = stat.rsplit_once(") ").and_then(|(_, r)| r.chars().next());
    if state == Some('Z') {
        return None;
    }
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
    let i = iface_name(ns);
    let ours = args.contains(&&b"nativetun"[..]) && args.contains(&i.as_bytes());
    ours.then_some(pid)
}

pub fn running(ns: &str) -> bool {
    live_pid(ns).is_some()
}

/// Stop usque (only if the pid really is ours) and remove its files.
pub fn stop(ns: &str) {
    if let Some(pid) = live_pid(ns) {
        // SAFETY: plain kill(2) on a pid we just checked.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..20 {
            if live_pid(ns).is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let _ = fs::remove_file(pid_path(ns));
    let _ = fs::remove_dir_all(work_dir(ns));
}

/// Last lines of usque's log (for error messages).
pub fn log_tail(ns: &str, n: usize) -> String {
    last_lines(&fs::read_to_string(log_path(ns)).unwrap_or_default(), n)
}

fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = lines[lines.len().saturating_sub(n)..].join(" | ");
    if tail.is_empty() { "(no output)".into() } else { tail }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_addresses() {
        let ok = r#"{"private_key":"K","ipv4":"192.0.2.2","ipv6":"2001:db8::1"}"#;
        assert_eq!(addresses(ok).unwrap(), ("192.0.2.2/32".into(), "2001:db8::1/128".into()));
        assert!(addresses(r#"{"private_key":"K","ipv4":"x","ipv6":"::1"}"#).is_err());
        assert!(addresses(r#"{"ipv4":"192.0.2.2","ipv6":"::1"}"#).is_err());
        assert!(addresses("not json").is_err());
    }

    #[test]
    fn endpoint_and_reasons() {
        assert_eq!(endpoint(r#"{"endpoint_v4":"192.0.2.1"}"#).as_deref(), Some("192.0.2.1:443"));
        assert_eq!(endpoint(r#"{"endpoint_v4":"x"}"#), None);
        assert!(explain("read tcp 1:2->3:443: read: connection reset by peer").contains("reset"));
        assert!(explain("dial: i/o timeout").contains("timeout"));
        assert!(explain("status 401").contains("rejects"));
        assert_eq!(explain("something odd"), "usque cannot open the tunnel");
    }

    #[test]
    fn tail_lines() {
        assert_eq!(last_lines("a\nb\n\nc\n", 2), "b | c");
        assert_eq!(last_lines("", 3), "(no output)");
    }
}
