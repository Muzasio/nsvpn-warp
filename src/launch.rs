//! Last step before an app starts (hidden command `launch`). It runs as root
//! inside the namespace's private mount view made by `ip netns exec`, so the
//! mounts below are seen only by this app:
//!
//! - hide: chosen folders look empty and read-only, chosen files look empty
//! - private_home: the home folder is swapped for a per-namespace folder
//!
//! Then it drops to the user for good and starts the app.

use crate::config::{Config, CONFIG_DIR};
use crate::netns::user_by_uid;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const HOMES: &str = "/var/lib/nsvpn-warp/home";
/// Folders under which hiding is allowed (plus the user's own home).
const HIDE_ROOTS: [&str; 5] = ["/mnt", "/media", "/srv", "/opt", "/home"];

pub fn launch(ns: &str, uid: u32, argv: &[String]) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("launch is internal".into());
    }
    if argv.is_empty() {
        return Err("launch: no command".into());
    }
    let (uid, gid, name, home) = user_by_uid(uid)?;
    let cfg = Config::load(Path::new(CONFIG_DIR))?;
    let s = &cfg.ns(ns)?.settings;
    let home = fs::canonicalize(&home).map_err(|e| format!("home folder: {e}"))?;

    for p in &s.hide {
        match hide_target(p, &home) {
            Ok(Some(t)) => hide(&t)?,
            Ok(None) => {}
            Err(e) => eprintln!("warning: not hiding {p}: {e}"),
        }
    }
    if s.private_home {
        let dir = private_home_dir(ns, uid, gid)?;
        mount(Some(&dir), &home, None, libc::MS_BIND | libc::MS_REC, None)?;
    }

    drop_root(&name, uid, gid)?;
    let err = Command::new(&argv[0]).args(&argv[1..]).current_dir(&home).exec();
    Err(format!("cannot start {}: {err}", argv[0]))
}

/// Resolve the real path and check it may be hidden. None = does not exist.
fn hide_target(p: &str, home: &Path) -> Result<Option<PathBuf>, String> {
    let real = match fs::canonicalize(p) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !allowed_hide(&real, home) {
        return Err("only folders inside your home, /mnt, /media, /srv or /opt (not the home itself)".into());
    }
    Ok(Some(real))
}

fn allowed_hide(real: &Path, home: &Path) -> bool {
    if real == home || real.starts_with(HOMES) {
        return false;
    }
    real.starts_with(home)
        || HIDE_ROOTS.iter().any(|r| real.starts_with(r) && real != Path::new(r))
}

fn hide(t: &Path) -> Result<(), String> {
    let ro = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if t.is_dir() {
        mount(None, t, Some("tmpfs"), ro, Some("size=4k,mode=0555"))
    } else {
        mount(Some(Path::new("/dev/null")), t, None, libc::MS_BIND, None)?;
        mount(None, t, None, libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY, None)
    }
}

/// /var/lib/nsvpn-warp/home/<ns>-<uid>, owned by the user, 0700.
fn private_home_dir(ns: &str, uid: u32, gid: u32) -> Result<PathBuf, String> {
    fs::DirBuilder::new().recursive(true).mode(0o755).create(HOMES).map_err(|e| e.to_string())?;
    let dir = Path::new(HOMES).join(format!("{ns}-{uid}"));
    match fs::symlink_metadata(&dir) {
        Ok(m) if !m.is_dir() => return Err(format!("{} is not a folder", dir.display())),
        Ok(_) => {}
        Err(_) => fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| e.to_string())?,
    }
    let c = CString::new(dir.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: valid C string; lchown does not follow symlinks.
    if unsafe { libc::lchown(c.as_ptr(), uid, gid) } != 0 {
        return Err(format!("chown {}: {}", dir.display(), io::Error::last_os_error()));
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn mount(src: Option<&Path>, target: &Path, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<(), String> {
    let c = |s: &[u8]| CString::new(s).map_err(|e| e.to_string());
    let src_c = c(src.map(|p| p.as_os_str().as_encoded_bytes()).unwrap_or(b"none"))?;
    let tgt_c = c(target.as_os_str().as_encoded_bytes())?;
    let fs_c = fstype.map(|f| c(f.as_bytes())).transpose()?;
    let data_c = data.map(|d| c(d.as_bytes())).transpose()?;
    // SAFETY: all pointers are valid C strings or null for the call.
    let r = unsafe {
        libc::mount(
            src_c.as_ptr(),
            tgt_c.as_ptr(),
            fs_c.as_ref().map_or(std::ptr::null(), |f| f.as_ptr()),
            flags,
            data_c.as_ref().map_or(std::ptr::null(), |d| d.as_ptr() as *const libc::c_void),
        )
    };
    if r != 0 {
        return Err(format!("mount {}: {}", target.display(), io::Error::last_os_error()));
    }
    Ok(())
}

fn drop_root(name: &str, uid: u32, gid: u32) -> Result<(), String> {
    let cname = CString::new(name).map_err(|e| e.to_string())?;
    // SAFETY: plain libc calls with valid arguments.
    unsafe {
        if libc::initgroups(cname.as_ptr(), gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            return Err(format!("cannot drop root: {}", io::Error::last_os_error()));
        }
        if libc::setuid(0) == 0 || libc::geteuid() == 0 {
            return Err("still root after dropping".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hide_rules() {
        let home = Path::new("/home/u");
        assert!(allowed_hide(Path::new("/home/u/Documents"), home));
        assert!(allowed_hide(Path::new("/mnt/data"), home));
        assert!(!allowed_hide(Path::new("/home/u"), home));
        assert!(!allowed_hide(Path::new("/mnt"), home));
        assert!(!allowed_hide(Path::new("/etc"), home));
        assert!(!allowed_hide(Path::new("/usr/bin"), home));
        assert!(!allowed_hide(Path::new("/"), home));
        assert!(!allowed_hide(Path::new("/var/lib/nsvpn-warp/home/x"), home));
        assert!(!allowed_hide(Path::new("/run/user/1000"), home));
    }
}
