// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Chrome can release the profile before its original process exits.
// Require a stable unlock and never delete, override or follow a profile lock.
use std::{
    fs,
    path::{Path, PathBuf},
    process::Child,
    time::{Duration, Instant},
};
type R<T> = Result<T, &'static str>;

// A crashed Linux browser may leave a symlink behind. Only Chromium
// may reclaim it. Treat an unknown host or process status as busy.
fn stale_local_lock(path: &Path) -> Option<bool> {
    let host = fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let target = fs::read_link(path).ok()?;
    let (owner, pid) = target.to_str()?.rsplit_once('-')?;
    let id = pid.parse::<i32>().ok()?;
    if owner != host.trim() || id <= 1 {
        return None;
    }
    // Signal zero only tests whether the process exists.
    Some(
        unsafe { libc::kill(id, 0) } == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH),
    )
}

pub fn busy(profile: &Path) -> R<bool> {
    let lock = profile.join("SingletonLock");
    match lock.symlink_metadata() {
        Ok(meta) => Ok(!meta.file_type().is_symlink() || stale_local_lock(&lock) != Some(true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("profile"),
    }
}
pub fn initialized(profile: &Path) -> bool {
    profile.symlink_metadata().is_ok_and(|m| m.is_dir())
        && profile
            .join("Local State")
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
}
pub fn selected(root: &Path) -> bool {
    root.join("UseChromeTestProfile").is_file()
}
pub fn choose(root: &Path, test: bool) -> R<()> {
    let pref = root.join("UseChromeTestProfile");
    if test != selected(root) {
        if test {
            fs::File::create_new(pref).map_err(|_| "profile")?;
        } else {
            fs::remove_file(pref).map_err(|_| "profile")?;
        }
    }
    Ok(())
}
pub struct Login {
    pub profile: PathBuf,
    child: Option<Child>,
    started: Instant,
    saw_lock: bool,
    free_since: Option<Instant>,
}
impl Login {
    pub fn new(profile: PathBuf, child: Child) -> Self {
        Self {
            profile,
            child: Some(child),
            started: Instant::now(),
            saw_lock: false,
            free_since: None,
        }
    }
    pub fn released(&mut self, confirmed: bool) -> R<bool> {
        let now = Instant::now();
        if let Some(child) = self.child.as_mut() {
            if let Some(status) = child.try_wait().map_err(|_| "launch")? {
                self.child = None;
                if !status.success() && !self.saw_lock {
                    return Err("launch");
                }
            }
        }
        if busy(&self.profile)? {
            self.saw_lock = true;
            self.free_since = None;
            return Ok(false);
        }
        if !initialized(&self.profile) {
            if self.child.is_none() {
                return Err("launch");
            }
            return Ok(false);
        }
        // No lock yet may simply mean a slow launch. A manual confirmation
        // handles platforms where the lock was never observed.
        if self.child.is_some()
            && !self.saw_lock
            && !(confirmed && now.duration_since(self.started) >= Duration::from_secs(3))
        {
            return Ok(false);
        }
        Ok(now.duration_since(*self.free_since.get_or_insert(now)) >= Duration::from_millis(700))
    }
}
impl Drop for Login {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    #[cfg(target_os = "linux")]
    #[test]
    fn stale_lock_is_never_removed_by_the_browser_provider() {
        let root = std::env::temp_dir().join(format!("qd-lock-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let lock = root.join("SingletonLock");
        let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        for (owner, id, expected) in [
            (host.trim(), pid, false),
            ("other-host", pid, true),
            (host.trim(), std::process::id(), true),
            (host.trim(), 0, true),
        ] {
            std::os::unix::fs::symlink(format!("{owner}-{id}"), &lock).unwrap();
            assert_eq!(busy(&root).unwrap(), expected);
            fs::remove_file(&lock).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn release_before_process_exit_and_relock() {
        let root = std::env::temp_dir().join(format!("qd-login-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        assert!(!selected(&root));
        choose(&root, true).unwrap();
        assert!(selected(&root));
        choose(&root, false).unwrap();
        assert!(!selected(&root));
        fs::write(root.join("Local State"), "{}").unwrap();
        let mut login = Login::new(
            root.clone(),
            Command::new("sleep").arg("5").spawn().unwrap(),
        );
        let lock = root.join("SingletonLock");
        assert!(!login.released(false).unwrap());
        std::os::unix::fs::symlink("absent", &lock).unwrap();
        assert!(!login.released(true).unwrap());
        fs::remove_file(&lock).unwrap();
        assert!(!login.released(false).unwrap());
        login.free_since = Some(Instant::now() - Duration::from_secs(1));
        fs::write(&lock, "").unwrap();
        assert!(!login.released(true).unwrap());
        fs::remove_file(&lock).unwrap();
        assert!(!login.released(false).unwrap());
        login.free_since = Some(Instant::now() - Duration::from_secs(1));
        assert!(login.released(false).unwrap());
        assert!(login.child.is_some());
        fs::remove_dir_all(root).unwrap();
    }
}
