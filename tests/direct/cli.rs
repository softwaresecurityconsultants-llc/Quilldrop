// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Headless Codex adapter. Built only into the QA executable with direct-tests.
use serde_json::Value;
use std::{
    env,
    io::{self, Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, &'static str>;
const LIMIT: usize = 4 * 1024 * 1024;

trait Launcher {
    fn executable(&self) -> Result<PathBuf>;
    fn prepare(&self, cmd: &mut Command);
    fn stop(&self, child: &mut Child);
}
#[cfg(unix)]
struct UnixLauncher;
#[cfg(unix)]
impl Launcher for UnixLauncher {
    fn executable(&self) -> Result<PathBuf> {
        if let Some(p) = env::var_os("QD_CODEX_BIN") {
            let path = PathBuf::from(p);
            return path
                .is_absolute()
                .then_some(path)
                .ok_or("set an absolute CLI path");
        }
        let mut paths: Vec<_> =
            env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
        #[cfg(target_os = "macos")]
        paths.extend([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        if let Some(home) = env::var_os("HOME") {
            paths.push(PathBuf::from(home).join(".local/bin"));
        }
        paths
            .into_iter()
            .filter(|p| p.is_absolute())
            .map(|p| p.join("codex"))
            .find(|p| p.is_file())
            .ok_or("Codex CLI not found")
    }
    fn prepare(&self, cmd: &mut Command) {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    fn stop(&self, child: &mut Child) {
        // The group belongs to this invocation, including inherited pipe writers.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    }
}
#[cfg(windows)]
struct WindowsLauncher;
#[cfg(windows)]
impl Launcher for WindowsLauncher {
    fn executable(&self) -> Result<PathBuf> {
        let path = if let Some(p) = env::var_os("QD_CODEX_BIN") {
            PathBuf::from(p)
        } else {
            env::split_paths(&env::var_os("PATH").unwrap_or_default())
                .filter(|p| p.is_absolute())
                .map(|p| p.join("codex.exe"))
                .find(|p| p.is_file())
                .ok_or("Select native codex.exe")?
        };
        if !path.is_absolute()
            || !path
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".exe")
        {
            return Err("Select native codex.exe");
        }
        Ok(path)
    }
    fn prepare(&self, cmd: &mut Command) {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    fn stop(&self, child: &mut Child) {
        if let Some(root) = env::var_os("SystemRoot") {
            let _ = Command::new(PathBuf::from(root).join("System32/taskkill.exe"))
                .args(["/PID", &child.id().to_string(), "/T", "/F"])
                .output();
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}
fn spawn(mut start: impl FnMut() -> io::Result<Child>) -> Result<Child> {
    match start() {
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted =>
        {
            thread::sleep(Duration::from_millis(150));
            start()
        }
        result => result,
    }
    .map_err(|_| "could not launch Codex, check installation and permissions")
}
fn run(os: &dyn Launcher, cmd: &mut Command, input: String, timeout: Duration) -> Result<Vec<u8>> {
    if input.len() > 4096 {
        return Err("oversized synthetic prompt");
    }
    os.prepare(cmd);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = spawn(|| cmd.spawn())?;
    let deadline = Instant::now() + timeout;
    let (tx, rx) = mpsc::channel();
    let mut stdin = child.stdin.take().unwrap();
    let writer = tx.clone();
    thread::spawn(move || {
        let sent = stdin.write_all(input.as_bytes()).map(|_| Vec::new());
        drop(stdin);
        let _ = writer.send((2, sent));
    });
    let pipes: [Box<dyn Read + Send>; 2] = [
        Box::new(child.stdout.take().unwrap()),
        Box::new(child.stderr.take().unwrap()),
    ];
    for (i, pipe) in pipes.into_iter().enumerate() {
        let tx = tx.clone();
        thread::spawn(move || {
            let mut buf = Vec::new();
            let read = pipe
                .take(LIMIT as u64 + 1)
                .read_to_end(&mut buf)
                .map(|_| buf);
            let _ = tx.send((i, read));
        });
    }
    drop(tx);
    let mut reaped = false;
    let result = (|| {
        let mut data = [Vec::new(), Vec::new(), Vec::new()];
        for _ in 0..3 {
            let (i, buf) = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| "CLI timed out, delivery unknown, do not resend")?;
            data[i] = buf.map_err(|_| "CLI pipe failed, do not resend")?;
            if data[i].len() > LIMIT {
                return Err("CLI output exceeds limit, do not resend");
            }
        }
        loop {
            if let Some(status) = child.try_wait().map_err(|_| "CLI wait failed")? {
                reaped = true;
                if !status.success() {
                    for stream in &data[..2] {
                        let msg = String::from_utf8_lossy(stream).to_ascii_lowercase();
                        if ["401", "login", "sign in", "access token"]
                            .iter()
                            .any(|w| msg.contains(w))
                        {
                            return Err("check codex login");
                        }
                    }
                    return Err("CLI exited unsuccessfully, do not resend");
                }
                return Ok(std::mem::take(&mut data[0]));
            }
            if Instant::now() >= deadline {
                return Err("CLI timed out, delivery unknown, do not resend");
            }
            thread::sleep(Duration::from_millis(20));
        }
    })();
    if result.is_err() && !reaped {
        os.stop(&mut child);
    }
    result
}
fn parse(bytes: &[u8], previous: Option<&str>) -> Result<(String, String)> {
    let mut thread = None;
    let mut reply = None;
    let mut done = false;
    for line in std::str::from_utf8(bytes)
        .map_err(|_| "invalid UTF-8")?
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let e: Value = serde_json::from_str(line).map_err(|_| "invalid CLI event")?;
        if done {
            return Err("events after completion");
        }
        match e["type"].as_str().ok_or("missing event type")? {
            "thread.started" => {
                let id = e["thread_id"].as_str().ok_or("missing CLI thread")?;
                if thread.is_some()
                    || previous.is_some_and(|p| p != id)
                    || id.len() != 36
                    || !id.bytes().enumerate().all(|(i, c)| {
                        if matches!(i, 8 | 13 | 18 | 23) {
                            c == b'-'
                        } else {
                            c.is_ascii_hexdigit()
                        }
                    })
                {
                    return Err("unexpected CLI thread");
                }
                thread = Some(id.to_owned());
            }
            "error" | "turn.failed" => return Err("CLI turn failed, do not resend"),
            "item.completed" if e["item"]["type"] == "agent_message" => {
                if reply.is_some() {
                    return Err("ambiguous CLI answers");
                }
                let raw = e["item"]["text"]
                    .as_str()
                    .ok_or("missing CLI answer")?
                    .trim();
                let text = if let Some((lang, tail)) =
                    raw.split_once('\n').filter(|(h, _)| h.starts_with("```"))
                {
                    if !matches!(lang.trim().to_lowercase().as_str(), "```" | "```json") {
                        return Err("unsupported reply format");
                    }
                    tail.strip_suffix("```").ok_or("incomplete reply")?.trim()
                } else {
                    raw
                };
                if text.is_empty() || text.len() > 4096 {
                    return Err("invalid reply size");
                }
                reply = Some(text.to_owned());
            }
            "turn.completed" => done = true,
            _ => {}
        }
    }
    if !done {
        return Err("incomplete CLI turn");
    }
    Ok((thread.ok_or("no CLI thread")?, reply.ok_or("no CLI reply")?))
}
pub struct Session {
    host: Box<dyn Launcher>,
    work: tempfile::TempDir,
    thread: Option<String>,
}
impl Session {
    pub fn new() -> Result<Self> {
        #[cfg(unix)]
        let host = Box::new(UnixLauncher);
        #[cfg(windows)]
        let host = Box::new(WindowsLauncher);
        Ok(Self {
            host,
            work: tempfile::tempdir().map_err(|_| "CLI directory")?,
            thread: None,
        })
    }
    fn check_launch(&self) -> Result<()> {
        let mut cmd = Command::new(self.host.executable()?);
        cmd.current_dir(self.work.path()).arg("--version");
        let output = run(
            &*self.host,
            &mut cmd,
            String::new(),
            Duration::from_secs(10),
        )?;
        let version = std::str::from_utf8(&output)
            .map_err(|_| "invalid CLI version")?
            .trim();
        if !version.starts_with("codex-cli ")
            || version.len() > 120
            || version.chars().any(char::is_control)
        {
            return Err("unexpected codex --version response");
        }
        println!("PASS · {} · {version}", env::consts::OS);
        Ok(())
    }
    pub fn ask(&mut self, prompt: &str) -> Result<String> {
        let mut cmd = Command::new(self.host.executable()?);
        cmd.current_dir(self.work.path())
            .args(["-a", "never", "exec", "--sandbox", "read-only"]);
        if let Some(id) = &self.thread {
            cmd.args(["resume", "--skip-git-repo-check", "--json", id, "-"]);
        } else {
            cmd.args(["--skip-git-repo-check", "--json", "-"]);
        }
        let out = run(
            &*self.host,
            &mut cmd,
            prompt.into(),
            Duration::from_secs(90),
        )?;
        let (id, text) = parse(&out, self.thread.as_deref())?;
        self.thread = Some(id);
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const ID: &str = "12345678-1234-1234-1234-123456789abc";
    fn events(messages: &[&str]) -> String {
        let mut s = format!("{}\n", json!({"type":"thread.started","thread_id":ID}));
        s.push_str("{\"type\":\"item.started\"}\n");
        for text in messages {
            s += &format!(
                "{}\n",
                json!({"type":"item.completed","item":{"type":"agent_message","text":text}})
            );
        }
        s + "{\"type\":\"turn.completed\"}\n"
    }
    #[test]
    fn fences_whitespace_unicode() {
        let answer = r#"{"answer":"x","note":"Done ✓","id":"ref"}"#;
        for s in [
            answer.into(),
            format!(" \n{answer}  "),
            format!("```JSON\r\n{answer}\r\n```"),
        ] {
            assert_eq!(parse(events(&[&s]).as_bytes(), Some(ID)).unwrap().1, answer);
        }
    }
    #[test]
    fn conflicting_stale_and_partial() {
        for bad in [
            events(&[]),
            events(&["a", "b"]),
            events(&[" "]),
            events(&["```json\n{"]),
            events(&["x"]) + "{}",
            String::from("bad"),
            String::from("{\"type\":\"turn.failed\"}"),
            events(&["x"])
                .lines()
                .take(3)
                .collect::<Vec<_>>()
                .join("\n"),
        ] {
            assert!(parse(bad.as_bytes(), None).is_err());
        }
        assert!(parse(events(&["x"]).as_bytes(), Some("wrong")).is_err());
    }
    #[cfg(unix)]
    fn shell(script: &str, ms: u64) -> Result<Vec<u8>> {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        run(
            &UnixLauncher,
            &mut cmd,
            "test".into(),
            Duration::from_millis(ms),
        )
    }
    #[cfg(unix)]
    #[test]
    fn exit_and_login() {
        assert!(shell("cat; exit 1", 2000).unwrap_err().contains("exited"));
        assert!(shell("cat; echo 401 >&2; exit 1", 2000)
            .unwrap_err()
            .contains("login"));
        assert_eq!(shell("cat", 2000).unwrap(), b"test");
    }
    #[cfg(unix)]
    #[test]
    fn bounded_output() {
        assert!(shell("cat; head -c 4200000 /dev/zero", 5000)
            .unwrap_err()
            .contains("limit"));
    }
    #[cfg(unix)]
    #[test]
    fn child_timeout_and_no_retry() {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("sent");
        let mut cmd = Command::new("/bin/sh");
        cmd.env("MARK", &marker).args([
            "-c",
            "cat; echo send >> \"$MARK\"; (sleep 1; echo orphan >> \"$MARK\") & wait",
        ]);
        let e = run(
            &UnixLauncher,
            &mut cmd,
            "x".into(),
            Duration::from_millis(400),
        )
        .unwrap_err();
        assert!(e.contains("timed out"));
        thread::sleep(Duration::from_secs(1));
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "send\n");
    }
    #[test]
    fn native_process_pipes() {
        let session = Session::new().unwrap();
        let mut cmd = Command::new(env::current_exe().unwrap());
        cmd.current_dir(session.work.path()).arg("--list");
        let output = run(
            &*session.host,
            &mut cmd,
            String::new(),
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&output).contains("native_process_pipes"));
    }
    #[test]
    fn only_retry_before_start() {
        for (reason, expected) in [
            (io::ErrorKind::WouldBlock, 2),
            (io::ErrorKind::PermissionDenied, 1),
        ] {
            let mut count = 0;
            assert!(spawn(|| {
                count += 1;
                Err(io::Error::from(reason))
            })
            .is_err());
            assert_eq!(count, expected);
        }
    }
}

// Standalone Cargo target. No browser, Java, GUI, fixtures or Quilldrop keys.
fn check_memory() -> Result<()> {
    eprintln!("Quilldrop TEST BUILD · Two synthetic prompts will use Codex CLI.");
    use ring::rand::{SecureRandom, SystemRandom};
    let mut random = [0u8; 4];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "random source unavailable")?;
    let code = format!("Q{:08X}", u32::from_le_bytes(random));
    let mut session = Session::new()?;
    let first = session.ask(&format!(
        "Use no tools. Remember the code {code}. Reply only with this code, exactly as written."
    ))?;
    if first != code {
        return Err("unexpected initial response");
    }
    println!("PASS 1/2 · exact first reply");
    let second = session
        .ask("Use no tools. Return only the previous code in lowercase, without formatting.")?;
    if second != code.to_ascii_lowercase() {
        return Err("unexpected recall response");
    }
    println!("PASS 2/2 · same CLI thread recalled the code");
    Ok(())
}
#[allow(dead_code)]
fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => check_memory(),
        [flag] if flag == "--check-launch" => Session::new().and_then(|s| s.check_launch()),
        _ => Err("Usage: qd-cli-check [--check-launch]"),
    };
    if let Err(reason) = result {
        eprintln!("FAIL · {reason}. No automatic resend.");
        std::process::exit(1);
    }
}
