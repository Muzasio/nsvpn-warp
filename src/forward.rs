//! Port forward: 127.0.0.1:<port> on the main system → 127.0.0.1:<port>
//! inside the namespace. So the normal browser can open an app's web page
//! (e.g. Stremio's 11470) while the app itself stays in the tunnel.
//!
//! How: as root, bind the listeners and move ONE thread into the namespace
//! (setns works per thread). Then the whole process drops to the owner user.
//! That thread makes the inside connections; the rest copies bytes.

use crate::config::{Config, CONFIG_DIR};
use crate::netns::{forward_pid_path, netns_name, user_by_uid};
use std::fs;
use std::io::{self, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Start the forwarder in the background (called by `up` as root).
pub fn spawn(ns: &str) -> Result<(), String> {
    stop(ns);
    let exe = crate::trust::trusted_exe()?;
    let mut c = Command::new(exe);
    c.args(["forward-run", ns]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // SAFETY: setsid() is async-signal-safe; detaches from our session.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = c.spawn().map_err(|e| format!("cannot start port forward: {e}"))?;
    fs::write(forward_pid_path(ns), child.id().to_string()).map_err(|e| e.to_string())?;
    Ok(())
}

/// Stop the forwarder, but only if the pid really is our forwarder.
pub fn stop(ns: &str) {
    let p = forward_pid_path(ns);
    let Ok(pid) = fs::read_to_string(&p).unwrap_or_default().trim().parse::<i32>() else {
        let _ = fs::remove_file(&p);
        return;
    };
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
    if args.len() >= 3 && args[1] == b"forward-run" && args[2] == ns.as_bytes() {
        // SAFETY: plain kill(2) on a pid we just checked.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let _ = fs::remove_file(&p);
}

/// The forwarder process itself (hidden command `forward-run <ns>`).
pub fn serve(ns: &str) -> Result<(), String> {
    let cfg = Config::load(Path::new(CONFIG_DIR))?;
    let n = cfg.ns(ns)?;
    let ports = n.settings.forward.clone();
    let (uid, gid, _, _) = user_by_uid(n.owner_uid)?;

    // 1. Listeners on the main system (root may bind ports < 1024).
    let mut listeners = vec![];
    for p in &ports {
        let l = TcpListener::bind(("127.0.0.1", *p)).map_err(|e| format!("port {p}: {e}"))?;
        listeners.push((*p, l));
    }
    // 2. One thread enters the namespace and makes inside connections.
    let nsfile = fs::File::open(Path::new("/run/netns").join(netns_name(ns))).map_err(|e| e.to_string())?;
    let (req_tx, req_rx) = mpsc::channel::<(u16, mpsc::Sender<io::Result<TcpStream>>)>();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    std::thread::spawn(move || {
        // SAFETY: setns on a valid fd; affects only this thread.
        let r = unsafe { libc::setns(nsfile.as_raw_fd(), libc::CLONE_NEWNET) };
        if r != 0 {
            let _ = ready_tx.send(Err(format!("setns: {}", io::Error::last_os_error())));
            return;
        }
        let _ = ready_tx.send(Ok(()));
        for (port, reply) in req_rx {
            let _ = reply.send(TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(5)));
        }
    });
    ready_rx.recv().map_err(|_| "connector thread died")??;

    // 3. Drop root for the whole process (all threads).
    drop_root(uid, gid)?;

    // 4. Quit by itself when the namespace goes away.
    let nspath = Path::new("/run/netns").join(netns_name(ns));
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(5));
        if !nspath.exists() {
            std::process::exit(0);
        }
    });

    let mut handles = vec![];
    for (port, l) in listeners {
        let tx = req_tx.clone();
        handles.push(std::thread::spawn(move || {
            for client in l.incoming().flatten() {
                let (rtx, rrx) = mpsc::channel();
                if tx.send((port, rtx)).is_err() {
                    return;
                }
                if let Ok(Ok(inner)) = rrx.recv() {
                    std::thread::spawn(move || pipe(client, inner));
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

fn drop_root(uid: u32, gid: u32) -> Result<(), String> {
    // SAFETY: plain libc calls; glibc applies setuid/setgid to all threads.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(gid) != 0
            || libc::setuid(uid) != 0
        {
            return Err(format!("cannot drop root: {}", io::Error::last_os_error()));
        }
        // Must not be able to get root back.
        if libc::setuid(0) == 0 || libc::geteuid() == 0 {
            return Err("still root after dropping".into());
        }
    }
    Ok(())
}

fn pipe(a: TcpStream, b: TcpStream) {
    let (Ok(a2), Ok(b2)) = (a.try_clone(), b.try_clone()) else { return };
    let t = std::thread::spawn(move || copy(a2, b2));
    copy(b, a);
    let _ = t.join();
}

fn copy(mut from: TcpStream, mut to: TcpStream) {
    let _ = io::copy(&mut from, &mut to);
    let _ = to.flush();
    let _ = to.shutdown(Shutdown::Write);
}
