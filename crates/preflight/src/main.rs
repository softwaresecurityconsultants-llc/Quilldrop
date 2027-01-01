// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
#[cfg(test)]
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls_pki_types::UnixTime;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
type R<T> = Result<T, &'static str>;
const URL: &str = "https://chatgpt.com/";
const LIMIT: u64 = 1024 * 1024;
#[allow(dead_code)]
mod platform;
mod chat_trust;
use chat_trust::validate;
#[cfg(test)] use chat_trust::roots;
#[cfg(any(test, target_os = "macos"))]
fn mac_locations(home: &std::path::Path) -> Vec<PathBuf> {
    [
        PathBuf::from("/Applications"),
        home.join("Applications"),
        PathBuf::from("/System/Volumes/Data/Applications"),
    ]
    .into_iter()
    .flat_map(|dir| {
        [
            "Google Chrome.app",
            "Utilities/Google Chrome.app",
            "Google/Google Chrome.app",
            "Browsers/Google Chrome.app",
        ]
        .map(|name| dir.join(name))
    })
    .collect()
}
fn executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}
#[cfg(target_os = "macos")]
fn chrome() -> R<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("missing")?);
    let mut seen = std::collections::HashSet::new();
    let mut failure = "missing";
    // Consult Launch Services lazily for relocated or renamed installations.
    let registered=std::iter::once_with(||{
        let result=Command::new("/usr/bin/osascript").args(["-l","JavaScript","-e",r#"ObjC.import('AppKit'); ObjC.unwrap($.NSWorkspace.sharedWorkspace.URLForApplicationWithBundleIdentifier('com.google.Chrome').path)"#]).output().ok()?;
        let path=PathBuf::from(std::str::from_utf8(&result.stdout).ok()?.trim());
        (result.status.success() && path.is_absolute()).then_some(path)
    }).flatten();
    for candidate in mac_locations(&home).into_iter().chain(registered) {
        let Ok(bundle) = candidate.canonicalize() else {
            continue;
        };
        if !seen.insert(bundle.clone()) {
            continue;
        }
        let path = bundle.join("Contents/MacOS/Google Chrome");
        if !executable_file(&path) {
            failure = "invalid";
            continue;
        }
        if Command::new("/usr/bin/codesign").args(["--verify",r#"-R=anchor apple generic and identifier "com.google.Chrome" and certificate leaf[subject.OU] = "EQHXZ8M8AV""#])
            .arg(&bundle).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s|s.success()){
            return Ok(path)
        }
        failure = "invalid";
    }
    Err(failure)
}
#[cfg(not(target_os = "macos"))]
fn chrome() -> R<PathBuf> {
    [
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/opt/google/chrome/google-chrome",
        "/usr/local/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/snap/bin/chromium",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| executable_file(p))
    .ok_or("missing")
}
// Keep only page routing and security evidence. The optional isolated adapter uses fixed functions without enabling Network or Runtime events.
fn report(value: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{value}");
    let _ = out.flush();
}
fn conversation(url: &str) -> Option<&str> {
    let key = url.strip_prefix("https://chatgpt.com/local/").or_else(|| {
        url.strip_prefix("https://chatgpt.com/")
            .filter(|s| s.starts_with("c/"))
    })?;
    let id = key.strip_prefix("c/").unwrap_or(key);
    if key.starts_with("c/") && url.starts_with("https://chatgpt.com/local/") {
        return None;
    }
    (id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        }))
    .then_some(key)
}
fn preview(url: &str) -> bool {
    let Some((host, path)) = url.strip_prefix("https://").and_then(|u| u.split_once('/')) else {
        return false;
    };
    let hex = |v: &str, n| {
        v.len() == n
            && v.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    if !host
        .strip_suffix("--3000--preview.chatgpt.site")
        .is_some_and(|v| hex(v, 32))
    {
        return false;
    }
    match path.split('/').collect::<Vec<_>>().as_slice() {
        ["download", n] => hex(n, 64),
        ["accept", n, s] => {
            hex(n, 64)
                && s.len() == 86
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        }
        _ => false,
    }
}
fn trusted_page(url: &str) -> bool {
    url.starts_with(URL)
}
#[derive(Default)]
struct ManagedChromeProvider {
    session: String,
    thread: String,
    frame: String,
    loader: String,
    site: bool,
    pending: bool,
    evidence: Option<Value>,
    renew: bool,
}
impl ManagedChromeProvider {
    fn reset(&mut self) {
        self.evidence = None;
        self.renew = true;
        report("loading")
    }
    fn update_frame(&mut self, f: &Value) {
        let id = f["id"].as_str().unwrap_or_default();
        let loader = f["loaderId"].as_str().unwrap_or_default();
        self.thread = conversation(f["url"].as_str().unwrap_or_default())
            .unwrap_or_default()
            .to_owned();
        let site = f["url"].as_str().is_some_and(trusted_page)
            && !id.is_empty()
            && !loader.is_empty()
            && f.get("unreachableUrl").is_none();
        if self.frame != id || self.loader != loader || self.site != site {
            self.reset();
            self.pending = false;
            self.frame = id.into();
            self.loader = loader.into();
            self.site = site;
        }
    }
    fn event(&mut self, e: &Value) -> R<()> {
        let p = &e["params"];
        if e["method"] == "Target.detachedFromTarget" && p["sessionId"] == self.session {
            return Err("closed");
        }
        if self.session.is_empty() || e["sessionId"] != self.session {
            return Ok(());
        }
        match e["method"].as_str() {
            Some("Inspector.detached" | "Inspector.targetCrashed") => return Err("closed"),
            Some("Page.frameStartedNavigating" | "Page.frameStartedLoading")
                if p["frameId"] == self.frame =>
            {
                self.pending = true;
                self.reset()
            }
            Some("Page.frameStoppedLoading") if p["frameId"] == self.frame && self.pending => {
                self.pending = false;
                self.reset()
            }
            Some("Page.frameNavigated") if p["frame"].get("parentId").is_none() => {
                self.update_frame(&p["frame"]);
                self.pending = false;
                self.reset()
            }
            Some("Page.navigatedWithinDocument") if p["frameId"] == self.frame => {
                self.pending = false;
                self.reset();
                if !p["url"].as_str().is_some_and(trusted_page) {
                    self.site = false;
                }
            }
            Some("Security.visibleSecurityStateChanged")
                if !self.pending && !self.renew && self.site =>
            {
                self.evidence = Some(p["visibleSecurityState"].clone());
                if self.status(UnixTime::now()) != "verified" {
                    report("blocked")
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn status(&self, now: UnixTime) -> &'static str {
        if self.pending || self.renew || !self.site {
            return "waiting";
        }
        match &self.evidence {
            None => "waiting",
            Some(state) if validate(state, now).is_ok() => "verified",
            Some(_) => "blocked",
        }
    }
}
fn chat_tabs(targets: &Value) -> Vec<String> {
    targets["targetInfos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| {
            t["type"] == "page"
                && t.get("subtype").is_none()
                && t["url"].as_str().and_then(conversation).is_some()
        })
        .filter_map(|t| t["targetId"].as_str().map(str::to_owned))
        .collect()
}
struct Pipe {
    input: BufReader<UnixStream>,
    output: UnixStream,
    id: u64,
    monitor: ManagedChromeProvider,
}
impl Pipe {
    fn call(&mut self, method: &str, params: Value) -> R<Value> {
        self.id += 1;
        let mut req = json!({"id":self.id,"method":method,"params":params});
        if !self.monitor.session.is_empty() && !method.starts_with("Target.") {
            req["sessionId"] = json!(self.monitor.session)
        }
        write!(self.output, "{req}\0").map_err(|_| "closed")?;
        let end = Instant::now() + Duration::from_secs(12);
        loop {
            let left = end
                .checked_duration_since(Instant::now())
                .ok_or("timeout")?;
            self.input
                .get_ref()
                .set_read_timeout(Some(left))
                .map_err(|_| "pipe")?;
            let mut bytes = Vec::new();
            self.input
                .by_ref()
                .take(LIMIT)
                .read_until(0, &mut bytes)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timeout",
                    _ => "pipe",
                })?;
            if bytes.pop() != Some(0) {
                return Err("closed");
            }
            let e: Value = serde_json::from_slice(&bytes).map_err(|_| "pipe")?;
            if e["id"] == self.id {
                if e.get("error").is_some() {
                    return Err("pipe");
                }
                return Ok(e["result"].clone());
            }
            self.monitor.event(&e)?;
        }
    }
    fn task(&mut self, raw: &str) -> R<String> {
        let data: Value = serde_json::from_str(raw).map_err(|_| "task")?;
        let id = data["id"].as_str().ok_or("task")?;
        if id != self.monitor.thread {
            return Err("tab");
        }
        let frame = self.monitor.frame.clone();
        let loader = self.monitor.loader.clone();
        let world = self.call(
            "Page.createIsolatedWorld",
            json!({"frameId":frame,"worldName":"Quilldrop"}),
        )?;
        let ctx = world["executionContextId"].as_i64().ok_or("world")?;
        if self.monitor.status(UnixTime::now()) != "verified"
            || self.monitor.loader != loader
            || self.monitor.thread != id
        {
            return Err("tab");
        }
        let answer=self.call("Runtime.callFunctionOn",json!({"executionContextId":ctx,"functionDeclaration":include_str!("chat.js"),"arguments":[{"value":data}],"returnByValue":true,"silent":true}))?;
        let text = answer["result"]["value"].as_str().ok_or("result")?;
        if text.len() > 160 || text.contains(['\n', '\r']) {
            return Err("invalid");
        }
        Ok(text.to_owned())
    }
    fn watch(&mut self, requests: std::sync::mpsc::Receiver<String>) -> R<()> {
        // Attach only to the blank startup page in our own profile, never an existing chat.
        let mut target = None;
        for _ in 0..40 {
            let tabs = self.call("Target.getTargets", json!({}))?;
            target = tabs["targetInfos"]
                .as_array()
                .and_then(|v| {
                    v.iter()
                        .find(|t| t["type"] == "page" && t["url"] == "about:blank")
                })
                .map(|v| v["targetId"].clone());
            if target.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut target = match target {
            Some(id) => id,
            None => {
                self.call("Target.createTarget", json!({"url":"about:blank"}))?["targetId"].clone()
            }
        };
        let attached = self.call(
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
        )?;
        self.monitor.session = attached["sessionId"].as_str().ok_or("pipe")?.to_owned();
        self.call("Page.enable", json!({}))?;
        report("loading");
        self.call("Page.navigate", json!({"url":URL}))?;
        let mut security = false;
        let mut claimed = false;
        loop {
            let tabs = chat_tabs(&self.call("Target.getTargets", json!({}))?);
            if !claimed && tabs.len() == 1 && target != tabs[0] {
                report("attaching");
                let previous = std::mem::take(&mut self.monitor.session);
                self.monitor = ManagedChromeProvider::default();
                self.call("Target.detachFromTarget", json!({"sessionId":previous}))?;
                target = json!(tabs[0]);
                let attached = self.call(
                    "Target.attachToTarget",
                    json!({"targetId":target,"flatten":true}),
                )?;
                self.monitor.session = attached["sessionId"].as_str().ok_or("pipe")?.to_owned();
                self.call("Page.enable", json!({}))?;
                security = false;
            }
            let tree = self.call("Page.getFrameTree", json!({}))?;
            self.monitor.update_frame(&tree["frameTree"]["frame"]);
            if self.monitor.renew && !self.monitor.pending && self.monitor.site {
                if security {
                    self.call("Security.disable", json!({}))?;
                }
                self.monitor.renew = false;
                self.monitor.evidence = None;
                self.call("Security.enable", json!({}))?;
                security = true;
            }
            let status = self.monitor.status(UnixTime::now());
            let status = if tree["frameTree"]["frame"]["unreachableUrl"]
                .as_str()
                .is_some_and(trusted_page)
            {
                "unreachable"
            } else if status == "blocked" {
                match self
                    .monitor
                    .evidence
                    .as_ref()
                    .and_then(|s| validate(s, UnixTime::now()).err())
                {
                    Some("tls") | None => "blocked",
                    Some(reason) => reason,
                }
            } else if status == "waiting" {
                if self.monitor.site && !self.monitor.pending {
                    "tls"
                } else {
                    "loading"
                }
            } else if status == "verified" {
                let action = json!({"kind":"health","tag":"Quilldrop-0000000000000000","id":self.monitor.thread}).to_string();
                match self.task(&action).as_deref() {
                    Ok("ready")
                        if !self.monitor.thread.is_empty()
                            && self.monitor.status(UnixTime::now()) == "verified" =>
                    {
                        "verified"
                    }
                    Ok("background")
                        if !self.monitor.thread.is_empty()
                            && self.monitor.status(UnixTime::now()) == "verified" =>
                    {
                        "background"
                    }
                    Ok("manual")=>"manual",
                    Ok("changed") => "changed",
                    Ok("login") => "login",
                    Ok("unknown") => "unknown",
                    Ok("codex") => "codex",
                    Ok("wrong") => "wrong",
                    _ => "inspect",
                }
            } else {
                status
            };
            let status = if !claimed
                && tabs.len() > 1
                && matches!(
                    status,
                    "verified" | "background" | "codex" | "loading" | "wrong"
                ) {
                "multiple"
            } else {
                status
            };
            if matches!(status, "verified" | "background") && !self.monitor.thread.is_empty() {
                report(&format!("{status} {}", self.monitor.thread));
            } else {
                report(status);
            }
            if let Ok(cmd) = requests.try_recv() {
                if let Some(task) = cmd.strip_prefix("TASK ") {
                    let answer = if status == "verified" {
                        self.task(task).unwrap_or_else(|_| "changed".into())
                    } else {
                        "blocked".into()
                    };
                    if answer == "filled" {
                        claimed = true;
                    }
                    report(&format!("RESULT {answer}"));
                } else if let Some((id, url)) = cmd.split_once(' ') {
                    if matches!(status, "verified" | "background")
                        && !id.is_empty()
                        && id == self.monitor.thread
                        && preview(url)
                    {
                        claimed = true;
                        self.call("Target.createTarget", json!({"url":url}))?;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(450));
        }
    }
}
fn manual_window(exe: PathBuf, dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-sync")
        .arg("--disable-extensions")
        .arg(format!("--user-data-dir={}", dir.display()))
        .arg(URL)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}
fn wait_login(window: &mut std::process::Child, input: libc::c_int) -> R<()> {
    loop {
        if let Some(exit) = window.try_wait().map_err(|_| "launch")? {
            return if exit.success() || exit.code().is_none() {
                Ok(())
            } else {
                Err("launch")
            };
        }
        let mut poll = libc::pollfd {
            fd: input,
            events: libc::POLLIN,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut poll, 1, 200) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err("closed");
        }
        if n > 0 {
            if poll.revents & libc::POLLIN == 0 {
                return Err("closed");
            }
            let mut byte = 0u8;
            if unsafe { libc::read(input, (&mut byte as *mut u8).cast(), 1) } != 1 || byte != b'c' {
                return Err("closed");
            }
            // Give a pending quit time to finish. Never kill the login window.
            for _ in 0..10 {
                if window.try_wait().map_err(|_| "launch")?.is_some() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            return Err("busy");
        }
    }
}
// Chrome owns this link. Never remove it, change it or signal its owner.
fn profile_busy(dir: &std::path::Path) -> bool {
    lock_busy(dir, chrome_process)
}
fn chrome_process(pid: libc::pid_t) -> bool {
    // Check only the executable name and process state. Never read tab URLs or arguments.
    let Ok(out) = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "stat=", "-o", "comm="])
        .output()
    else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let Some((state, name)) = line.trim().split_once(char::is_whitespace) else {
        return true;
    };
    let name = name.trim().to_ascii_lowercase();
    !state.starts_with('Z') && (name.contains("chrome") || name.contains("chromium"))
}
fn lock_busy(dir: &std::path::Path, owner: fn(libc::pid_t) -> bool) -> bool {
    let Ok(link) = std::fs::read_link(dir.join("SingletonLock")) else {
        return false;
    };
    let Some(pid) = link
        .to_str()
        .and_then(|s| s.rsplit_once('-'))
        .and_then(|(_, s)| s.parse::<libc::pid_t>().ok())
        .filter(|id| *id > 1)
    else {
        return false;
    };
    // Signal zero only checks whether a process exists.
    if unsafe { libc::kill(pid, 0) } == 0 {
        owner(pid)
    } else {
        std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
}
fn await_profile(
    dir: &std::path::Path,
    input: libc::c_int,
    limit: Duration,
    owner: fn(libc::pid_t) -> bool,
) -> R<()> {
    let start = Instant::now();
    let mut waited = false;
    while lock_busy(dir, owner) {
        if start.elapsed() >= limit {
            return Err("busy");
        }
        report("releasing");
        waited = true;
        let mut poll = libc::pollfd {
            fd: input,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 450) } != 0 {
            return Err("closed");
        }
    }
    if waited {
        report("opening");
        std::thread::sleep(Duration::from_millis(600));
    }
    Ok(())
}
fn choose_profile(
    base: &std::path::Path,
    preferred: usize,
    allow_fallback: bool,
    input: libc::c_int,
) -> R<(usize, PathBuf)> {
    let names = ["Experimental Chrome", "Chrome 2"];
    let first = base.join(names[preferred]);
    match await_profile(&first, input, Duration::from_millis(1350), chrome_process) {
        Ok(()) => Ok((preferred, first)),
        Err("busy") if allow_fallback => {
            let second = base.join(names[1 - preferred]);
            await_profile(&second, input, Duration::from_secs(3), chrome_process)?;
            Ok((1 - preferred, second))
        }
        Err(e) => Err(e),
    }
}
fn run() -> R<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    report("finding");
    let executable = chrome()?;
    report("profilecheck");
    let base = PathBuf::from(std::env::var_os("HOME").ok_or("profile")?)
        .join("Library/Application Support/Quilldrop");
    let preferred = usize::from(std::env::args_os().any(|a| a == "--second"));
    let (index, dir) = choose_profile(
        &base,
        preferred,
        !std::env::args_os().any(|a| a == "--fixed"),
        0,
    )?;
    report(if index == 1 { "PROFILE 1" } else { "PROFILE 0" });
    for folder in [dir.parent().unwrap(), dir.as_path()] {
        std::fs::create_dir_all(folder).map_err(|_| "profile")?;
        let meta = folder.symlink_metadata().map_err(|_| "profile")?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } {
            return Err("profile");
        }
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "profile")?;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--signin")) {
        if profile_busy(&dir) {
            return Err("busy");
        }
        let mut window = manual_window(executable, &dir)
            .spawn()
            .map_err(|_| "launch")?;
        report("signin");
        wait_login(&mut window, 0)?;
        report("finished");
        return Ok(());
    }

    if profile_busy(&dir) {
        return Err("busy");
    }
    report("opening");
    let (local, remote) = UnixStream::pair().map_err(|_| "pipe")?;
    let fd = remote.as_raw_fd();
    let mut cmd = Command::new(executable);
    cmd.args([
        "--remote-debugging-pipe",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
    ])
    .arg(format!("--user-data-dir={}", dir.display()))
    .arg("about:blank")
    .process_group(0)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    // Chrome reads fd 3 and writes fd 4. Duplicate before overwriting either descriptor.
    unsafe {
        cmd.pre_exec(move || {
            let duplicate = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 5);
            if duplicate < 0 || libc::dup2(duplicate, 3) < 0 || libc::dup2(duplicate, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(duplicate);
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|_| "launch")?;
    drop(remote);
    report("attaching");
    let shutdown = local.try_clone().map_err(|_| "pipe")?;
    let (tx, rx) = std::sync::mpsc::channel();
    // The native parent holds stdin open for the lifetime of this session.
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if line.len() > 500000 || tx.send(line).is_err() {
                break;
            }
        }
        // Wake a pending read while keeping Browser.close writable.
        let _ = shutdown.shutdown(std::net::Shutdown::Read);
    });
    let mut pipe = Pipe {
        input: BufReader::new(local.try_clone().map_err(|_| "pipe")?),
        output: local,
        id: 0,
        monitor: ManagedChromeProvider::default(),
    };
    let result = pipe.watch(rx);
    let result = if result.is_err() && result != Err("timeout") && pipe.monitor.session.is_empty() {
        Err("startup")
    } else {
        result
    };
    report("closed");
    let _ = pipe
        .output
        .write_all(b"{\"id\":0,\"method\":\"Browser.close\"}\0");
    drop(pipe);
    for _ in 0..25 {
        if child.try_wait().ok().flatten().is_some() {
            return result;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    result
}
fn main() {
    if std::env::args_os().nth(1).is_some() {
        eprintln!("quilldrop-check takes no command-line arguments");
        std::process::exit(2);
    }
    if let Err(e) = run() {
        report(e)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn now() -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(1796083200))
    }
    fn sample() -> Value {
        json!({"securityState":"secure","certificateSecurityState":{"modernSSL":true,"certificate":[STANDARD.encode(include_bytes!("../certs/leaf.der")),STANDARD.encode(include_bytes!("../certs/we1x.der"))]}})
    }
    #[test]
    fn manual_signin_is_visible_and_separate_from_monitoring() {
        let cmd = manual_window(
            "chrome".into(),
            std::path::Path::new("/profile with spaces"),
        );
        let args: Vec<_> = cmd.get_args().map(|v| v.to_str().unwrap()).collect();
        assert!(args.contains(&"--user-data-dir=/profile with spaces"));
        assert_eq!(args.last(), Some(&URL));
        assert!(!args.iter().any(|a| a.contains("debugging")
            || a.contains("automation")
            || a.contains("headless")));
    }
    #[test]
    fn login_handoff() {
        let (reader, mut parent) = UnixStream::pair().unwrap();
        let mut normal = Command::new("true").spawn().unwrap();
        assert_eq!(wait_login(&mut normal, reader.as_raw_fd()), Ok(()));
        let mut failed = Command::new("false").spawn().unwrap();
        assert_eq!(wait_login(&mut failed, reader.as_raw_fd()), Err("launch"));
        let mut busy = Command::new("sleep").arg("10").spawn().unwrap();
        parent.write_all(b"c").unwrap();
        assert_eq!(wait_login(&mut busy, reader.as_raw_fd()), Err("busy"));
        assert!(busy.try_wait().unwrap().is_none());
        drop(parent);
        assert_eq!(wait_login(&mut busy, reader.as_raw_fd()), Err("closed"));
        busy.kill().unwrap();
        busy.wait().unwrap();
    }
    #[test]
    fn shutdown_leaves_close_command_writable() {
        let (mut local, mut chrome) = UnixStream::pair().unwrap();
        local
            .try_clone()
            .unwrap()
            .shutdown(std::net::Shutdown::Read)
            .unwrap();
        local.write_all(b"Browser.close").unwrap();
        let mut msg = [0; 13];
        chrome.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"Browser.close");
    }
    #[test]
    fn tab_candidates() {
        let url = "https://chatgpt.com/local/12345678-aaaa-bbbb-cccc-123456789abc";
        let mut tabs = json!({"targetInfos":[{"type":"page","targetId":"a","url":url},{"type":"worker","targetId":"w","url":url},{"type":"page","targetId":"x","url":"https://chatgpt.com.evil.test/"},{"type":"page","targetId":"s","url":URL}]});
        assert_eq!(chat_tabs(&tabs), ["a"]);
        tabs["targetInfos"][1]["type"] = json!("page");
        assert_eq!(chat_tabs(&tabs), ["a", "w"]);
    }
    #[test]
    fn discovery() {
        let dirs = mac_locations(std::path::Path::new("/Users/Test User"));
        for name in [
            "/Applications/Google Chrome.app",
            "/Users/Test User/Applications/Google Chrome.app",
            "/Applications/Browsers/Google Chrome.app",
        ] {
            assert!(dirs.contains(&PathBuf::from(name)));
        }
        assert!(!executable_file(std::path::Path::new("/")));
        assert!(executable_file(&std::env::current_exe().unwrap()));
    }
    #[test]
    fn profile_lock() {
        use std::os::unix::fs::symlink;
        let d = std::env::temp_dir().join(format!("qd-profile-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let link = d.join("SingletonLock");
        let (input, parent) = UnixStream::pair().unwrap();
        symlink(format!("test-machine-{}", std::process::id()), &link).unwrap();
        assert_eq!(
            await_profile(&d, input.as_raw_fd(), Duration::ZERO, |_| true),
            Err("busy")
        );
        drop(parent);
        assert_eq!(
            await_profile(&d, input.as_raw_fd(), Duration::from_secs(1), |_| true),
            Err("closed")
        );
        assert!(
            !profile_busy(&d),
            "unrelated reused PID must not block the profile"
        );
        assert!(link.is_symlink());
        std::fs::remove_file(&link).unwrap();
        assert!(!profile_busy(&d));
        std::fs::remove_dir(d).unwrap();
    }
    #[test]
    fn release_after_delay() {
        let d = std::env::temp_dir().join(format!("qd-delay-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let link = d.join("SingletonLock");
        std::os::unix::fs::symlink(format!("test-machine-{}", std::process::id()), &link).unwrap();
        let (input, _parent) = UnixStream::pair().unwrap();
        let cleanup = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            std::fs::remove_file(link).unwrap();
        });
        assert_eq!(
            await_profile(&d, input.as_raw_fd(), Duration::from_secs(4), |_| true),
            Ok(())
        );
        cleanup.join().unwrap();
        std::fs::remove_dir(d).unwrap();
    }
    #[test]
    fn reject_invalid_browser_evidence() {
        for field in ["certificateHasWeakSignature", "certificateHasSha1Signature"] {
            let mut state = sample();
            state["certificateSecurityState"][field] = json!(true);
            assert!(validate(&state, now()).is_err());
        }
        for chain in [
            json!([]),
            json!(["bad"]),
            json!([STANDARD.encode(include_bytes!("../certs/we1x.der"))]),
        ] {
            let mut state = sample();
            state["certificateSecurityState"]["certificate"] = chain;
            assert!(validate(&state, now()).is_err());
        }
        let mut state = sample();
        state["certificateSecurityState"]["certificateNetworkError"] =
            json!("net::ERR_CERT_AUTHORITY_INVALID");
        assert!(validate(&state, now()).is_err());
    }
    #[test]
    fn expiry() {
        assert_eq!(roots().unwrap().len(), 8);
        assert!(validate(&sample(), now()).is_ok());
        assert!(validate(
            &sample(),
            UnixTime::since_unix_epoch(Duration::from_secs(1900000000))
        )
        .is_err());
    }
    #[test]
    fn monitored_tab() {
        let mut m = ManagedChromeProvider {
            session: "ours".into(),
            ..Default::default()
        };
        m.update_frame(&json!({"id":"f","loaderId":"l","url":URL}));
        m.renew = false;
        let mut e = json!({"method":"Security.visibleSecurityStateChanged","sessionId":"other","params":{"visibleSecurityState":sample()}});
        m.event(&e).unwrap();
        assert_eq!(m.status(now()), "waiting");
        e["sessionId"] = json!("ours");
        m.event(&e).unwrap();
        assert_eq!(m.status(now()), "verified");
        let mut invalid = e.clone();
        invalid["params"]["visibleSecurityState"]["certificateSecurityState"]["certificate"][0] =
            json!("bad");
        m.event(&invalid).unwrap();
        assert_eq!(m.status(now()), "blocked");
        m.event(&e).unwrap();
        assert_eq!(m.status(now()), "verified");
        m.event(&json!({"method":"Page.frameStartedLoading","sessionId":"ours","params":{"frameId":"f"}})).unwrap();
        assert_eq!(m.status(now()), "waiting");
        m.update_frame(&json!({"id":"f","loaderId":"2","url":"https://chatgpt.com.example.org/"}));
        m.event(&e).unwrap();
        assert_eq!(m.status(now()), "waiting");
        assert!(m
            .event(&json!({"method":"Target.detachedFromTarget","params":{"sessionId":"ours"}}))
            .is_err());
    }
}

#[cfg(test)]
mod pipe_test {
    use super::*;
    #[test]
    fn one_navigation_and_no_network_or_input_commands() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let mut visited = 0;
            let mut reads = 0;
            loop {
                let mut line = Vec::new();
                reader.read_until(0, &mut line).unwrap();
                assert_eq!(line.pop(), Some(0));
                let cmd: Value = serde_json::from_slice(&line).unwrap();
                let out = match cmd["method"].as_str().unwrap() {
                    "Target.getTargets" => {
                        json!({"targetInfos":[{"type":"page","url":"about:blank","targetId":"new"}]})
                    }
                    "Target.attachToTarget" => {
                        assert_eq!(cmd["params"]["targetId"], "new");
                        json!({"sessionId":"ours"})
                    }
                    "Page.enable" => json!({}),
                    "Page.navigate" => {
                        assert_eq!(cmd["params"]["url"], URL);
                        visited += 1;
                        json!({})
                    }
                    "Page.getFrameTree" => {
                        reads += 1;
                        if reads == 3 {
                            break;
                        }
                        json!({"frameTree":{"frame":{"id":"f","loaderId":"l","url":URL}}})
                    }
                    "Security.enable" => {
                        let event = json!({"method":"Security.visibleSecurityStateChanged","sessionId":"ours","params":{"visibleSecurityState":{"securityState":"insecure"}}});
                        write!(server, "{event}\0").unwrap();
                        json!({})
                    }
                    _ => panic!("Unexpected CDP method"),
                };
                write!(server, "{}\0", json!({"id":cmd["id"],"result":out})).unwrap();
            }
            assert_eq!(visited, 1)
        });
        let mut pipe = Pipe {
            input: BufReader::new(client.try_clone().unwrap()),
            output: client,
            id: 0,
            monitor: ManagedChromeProvider::default(),
        };
        assert!(pipe.watch(std::sync::mpsc::channel().1).is_err());
        assert_eq!(pipe.monitor.status(UnixTime::now()), "blocked");
        thread.join().unwrap();
    }
}

#[test]
fn origins() {
    let id = "11111111-2222-3333-4444-555555555555";
    assert_eq!(conversation(&format!("{URL}local/{id}")), Some(id));
    assert_eq!(
        conversation(&format!("{URL}c/{id}")),
        Some(format!("c/{id}").as_str())
    );
    assert!(conversation(&format!("{URL}local/c/{id}")).is_none());
    for u in [
        "http://chatgpt.com/",
        "https://chatgpt.com.evil/",
        "https://chatgpt.com@evil/",
        "https://evil/chatgpt.com/",
    ] {
        assert!(!trusted_page(u))
    }
    for u in [
        "https://chatgpt.com/local/invalid",
        "https://chatgpt.com/",
        "https://chatgpt.com/c/invalid",
    ] {
        assert!(conversation(u).is_none())
    }
    let u = format!(
        "https://{}--3000--preview.chatgpt.site/download/{}",
        "a".repeat(32),
        "b".repeat(64)
    );
    assert!(preview(&u));
    assert!(!preview(&(u.clone() + "?x")));
    assert!(!preview(&u.replace(".site/", ".site.evil/")));
    assert!(preview(&format!(
        "{}/{}",
        u.replace("download", "accept"),
        "A".repeat(86)
    )));
}

#[test]
#[ignore = "Set QD_TLS_SAMPLE to public CDP visibleSecurityState JSON"]
fn inspect_real_chain() {
    let bytes = std::fs::read(std::env::var("QD_TLS_SAMPLE").unwrap()).unwrap();
    let state: Value = serde_json::from_slice(&bytes).unwrap();
    let decision = validate(&state, UnixTime::now());
    println!("Quilldrop TLS verdict {decision:?}");
    if let Ok(expected) = std::env::var("QD_TLS_EXPECT") {
        assert_eq!(decision.err().unwrap_or("verified"), expected);
    }
}

#[test]
#[ignore = "Run through bash certify.sh --profiles with disposable browser profiles"]
fn profile_matrix_probe() {
    let base = PathBuf::from(std::env::var_os("QD_TEST_BASE").unwrap());
    let preferred = std::env::var("QD_PREFERRED").unwrap().parse().unwrap();
    let expected = std::env::var("QD_EXPECT").unwrap();
    let (_parent, input) = UnixStream::pair().unwrap();
    let actual = choose_profile(
        &base,
        preferred,
        std::env::var_os("QD_FIXED").is_none(),
        input.as_raw_fd(),
    );
    let result = match actual {
        Ok((n, _)) => n.to_string(),
        Err(e) => e.into(),
    };
    assert_eq!(result, expected)
}
