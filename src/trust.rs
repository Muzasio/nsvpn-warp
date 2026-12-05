//! Refuse to ask for root unless this binary can only be changed by root.
//! Otherwise any program running as the user could swap the binary and get
//! root the next time the password is typed.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The only path the polkit policy allows.
pub const INSTALL_PATH: &str = "/usr/local/bin/nsvpn-warp";

/// Return this binary's real path if it and every folder above it are owned
/// by root and not writable by group or others.
pub fn trusted_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| format!("cannot find own path: {e}"))?;
    check_chain(&exe)?;
    Ok(exe)
}

fn check_chain(exe: &Path) -> Result<(), String> {
    let mut cur = Some(exe);
    while let Some(p) = cur {
        check_one(p).map_err(|why| {
            format!(
                "{why}\nRefusing to ask for root: a normal user could change this program.\n\
                 Install it first:\n  sudo install -o root -g root -m 755 target/release/nsvpn-warp {INSTALL_PATH}"
            )
        })?;
        cur = p.parent();
    }
    Ok(())
}

/// Find an outside program that runs with privileges (e.g. usque) in the
/// system folders, and check that only root can change it.
pub fn trusted_program(name: &str) -> Result<PathBuf, String> {
    let p = ["/usr/bin", "/usr/local/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} is not installed (looked in /usr/bin and /usr/local/bin)"))?;
    let mut cur = Some(p.as_path());
    while let Some(c) = cur {
        check_one(c).map_err(|why| format!("{why}\nRefusing to run {name} with privileges."))?;
        cur = c.parent();
    }
    Ok(p)
}

fn check_one(p: &Path) -> Result<(), String> {
    let m = std::fs::metadata(p).map_err(|e| format!("cannot check {}: {e}", p.display()))?;
    if m.uid() != 0 {
        return Err(format!("{} is not owned by root", p.display()));
    }
    // Sticky folders like /tmp are still unsafe for a binary, so no exception.
    if m.mode() & 0o022 != 0 {
        return Err(format!("{} can be changed by group or others", p.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_binary_is_trusted() {
        assert!(check_chain(Path::new("/usr/bin/ip")).is_ok() || !Path::new("/usr/bin/ip").exists());
    }

    #[test]
    fn user_binary_is_refused() {
        // The test binary lives in the user's target/ folder.
        let me = std::env::current_exe().unwrap();
        assert!(check_chain(&me).is_err());
    }

    #[test]
    fn tmp_is_refused() {
        assert!(check_chain(Path::new("/tmp")).is_err());
    }
}
