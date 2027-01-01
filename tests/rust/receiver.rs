// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::{ChildStdout, Stdio},
};
struct Process(Child, BufReader<ChildStdout>);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Process {
    fn new(cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        Self(child, BufReader::new(out))
    }
    fn line(&mut self, input: Option<&str>) -> String {
        if let Some(s) = input {
            writeln!(self.0.stdin.as_mut().unwrap(), "{s}").unwrap();
        }
        let mut line = String::new();
        assert!(self.1.read_line(&mut line).unwrap() > 0, "child exited");
        line.trim().to_owned()
    }
}
#[derive(Default)]
pub struct Session {
    java: Option<Process>,
    drag: Option<Process>,
    storage: Option<tempfile::TempDir>,
}
impl Session {
    pub fn request(&mut self, w: &Path, p: &Value) -> Value {
        let cwd = w.join("setup");
        let s = |key: &str| p[key].as_str().unwrap_or("");
        let path = || {
            let f = PathBuf::from(s("path"));
            let root = self.storage.as_ref().unwrap().path();
            assert!(!f.components().any(|v| v == std::path::Component::ParentDir));
            assert!(f.starts_with(w) || f.starts_with(root), "{f:?}");
            if let Ok(parent) = f.parent().unwrap().canonicalize() {
                assert!(f == root || parent.starts_with(w) || parent.starts_with(root))
            }
            if s("op") != "link" {
                assert!(!f.is_symlink())
            }
            f
        };
        match s("op") {
            "init" => {
                let dir = tempfile::tempdir_in("/dev/shm").unwrap();
                let mut config = json!({"storage":dir.path(),"drag":env::var("QD_DRAG_TEST").as_deref()==Ok("private-xvfb")&&env::var("DISPLAY").is_ok()&&env::var("QD_DRAG_DISPLAY")==env::var("DISPLAY")});
                self.storage = Some(dir);
                for k in [
                    "QD_LOCAL_JAR",
                    "QD_STRESS_BYTES",
                    "QD_PART_SIZE",
                    "QD_DRAIN_ALL",
                    "QD_KEEP_TEST",
                    "QD_MOCK",
                    "QD_ACTIONS_TEST",
                    "QD_NATIVE_VERIFIER",
                ] {
                    config[k] = json!(env::var(k).ok())
                }
                config
            }
            "write" => {
                let f = path();
                let mut out = fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .create(true)
                    .create_new(p["exclusive"] == true)
                    .open(f)
                    .unwrap();
                out.write_all(&B64.decode(s("data")).unwrap()).unwrap();
                Value::Null
            }
            "read" => {
                let f = path();
                if !f.exists() {
                    return Value::Null;
                }
                let b = fs::read(f).unwrap();
                match s("type") {
                    "hash" => json!(sha(&b)),
                    "utf8" => json!(String::from_utf8_lossy(&b)),
                    _ => json!(B64.encode(b)),
                }
            }
            "list" => {
                let f = path();
                if !f.exists() {
                    return Value::Null;
                }
                json!(fs::read_dir(f)
                    .unwrap()
                    .map(|v| v.unwrap().file_name().into_string().unwrap())
                    .collect::<Vec<_>>())
            }
            "replace" => {
                let f = cwd.join("Protocol.txt");
                fs::remove_file(&f).unwrap();
                std::os::unix::fs::symlink(path(), f).unwrap();
                Value::Null
            }
            "link" => json!(fs::read_link(path()).unwrap()),
            "extract" => {
                let b = fs::read(path()).unwrap();
                assert!(!cwd.exists());
                let entries = if s("digest").is_empty() {
                    // Unsigned browser-only methods fixture.
                    setup::unpack(&b).unwrap()
                } else {
                    let Some(files) = setup::verified(&b, s("digest"), s("key"), s("sig"), Some(s("pin"))) else {
                        return json!(false);
                    };
                    let invite: Value = serde_json::from_slice(&files["invitation.json"]).unwrap();
                    let key = invite["key"].as_str().unwrap();
                    if !sha(format!("Quilldrop keys v2\n{key}").as_bytes()).eq_ignore_ascii_case(s("fp")) {
                        return json!(false);
                    }
                    files
                };
                let jar = env::var("QD_LOCAL_JAR").as_deref() == Ok("1");
                let (name, file) = if jar {
                    ("Receiver.jar", "protocol/receivers/01-java21/Receiver.jar")
                } else {
                    ("Receiver.java", "receiver-java/original/Receiver.java")
                };
                assert_eq!(entries.contains_key("Receiver.java"), !jar);
                assert_eq!(entries.contains_key("Receiver.jar"), jar);
                assert_eq!(entries[name], fs::read(file).unwrap());
                setup::extract(&entries, &cwd);
                json!(sha(&b))
            }
            "launch" => {
                let java = |id: &str| {
                    let mut c = Command::new("java");
                    if env::var("QD_LOCAL_JAR").as_deref() == Ok("1") {
                        c.args(["-jar", "Receiver.jar"]);
                    } else {
                        c.arg("Receiver.java");
                    }
                    c.current_dir(&cwd)
                        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
                        .env_remove("QUILLDROP_MAC_PUBLIC")
                        .env("CODEX_THREAD_ID", id);
                    if !s("key").is_empty() {
                        c.env("QUILLDROP_MAC_PUBLIC", s("key"));
                    }
                    c
                };
                let (id, origin, fp) = (s("id"), s("origin"), s("fp"));
                let mut cmd = java(id);
                if !origin.is_empty() {
                    let check = java(id).arg("check").output().unwrap();
                    assert!(check.status.success());
                    assert_eq!(String::from_utf8_lossy(&check.stdout).trim(), "QD_READY_1");
                    let blocked = |i: &str, o: &str, reason: &str| {
                        let out = java(i).args(["bridge", o, fp]).output().unwrap();
                        let msg = String::from_utf8_lossy(&out.stderr);
                        assert_eq!(out.status.code(), Some(1));
                        assert!(msg.contains(&format!("QD_BLOCKED_1 {reason}")), "{msg}")
                    };
                    blocked("", origin, "CODEX");
                    blocked("invalid", origin, "CODEX");
                    blocked(id, &format!("{origin}.example.org"), "PREVIEW");
                    let occupied = TcpListener::bind("127.0.0.1:3000")
                        .expect("Free port 3000 for loopback test");
                    blocked(id, origin, "PORT");
                    assert_eq!(occupied.local_addr().unwrap().port(), 3000);
                    assert_eq!(
                        fs::read_dir(self.storage.as_ref().unwrap().path())
                            .unwrap()
                            .count(),
                        0
                    );
                    assert!(!fs::read_dir(&cwd).unwrap().any(|e| {
                        let name = e.unwrap().file_name().into_string().unwrap();
                        name.ends_with("-fingerprint.txt") || name.ends_with("-pairing-reply.json")
                    }));
                    drop(occupied);
                    cmd.args(["bridge", origin, fp]);
                } else {
                    cmd.args(["pair", fp]);
                }
                self.java = Some(Process::new(&mut cmd));
                Value::Null
            }
            "line" => json!(self.java.as_mut().unwrap().line(p["input"].as_str())),
            "active" => json!(self.java.as_mut().unwrap().0.try_wait().unwrap().is_none()),
            "exit" => {
                assert!(self.java.take().unwrap().0.wait().unwrap().success());
                Value::Null
            }
            "get" => {
                let url = s("url");
                assert!(url.starts_with("http://127.0.0.1:3000/"));
                let out = Command::new("curl")
                    .args(["-q", "--noproxy", "*", "--max-time", "5", "-si", url])
                    .output()
                    .unwrap();
                if out.status.code() == Some(7) {
                    return Value::Null;
                }
                assert!(out.status.success());
                let raw = String::from_utf8(out.stdout).unwrap();
                let (h, b) = raw.split_once("\r\n\r\n").unwrap();
                json!({"status":h.split_whitespace().nth(1).unwrap().parse::<u32>().unwrap(),"headers":h,"body":b})
            }
            "native" => {
                let mut c = Command::new(env::var("QD_NATIVE_VERIFIER").unwrap());
                c.arg(path());
                for v in p["args"].as_array().unwrap() {
                    c.arg(v.as_str().unwrap());
                }
                assert!(c.status().unwrap().success());
                Value::Null
            }
            "drag" => {
                if p["x"].is_number() {
                    let f = cwd.join("window-drag.bin");
                    fs::write(&f, b"Quilldrop test").unwrap();
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&f)
                        .unwrap()
                        .set_len(32200014)
                        .unwrap();
                    self.drag = Some(Process::new(
                        Command::new("java")
                            .arg("-cp")
                            .arg(env::var("QD_DRAG_CLASSES").unwrap())
                            .arg("DragSource")
                            .arg(f)
                            .arg(p["x"].to_string())
                            .arg(p["y"].to_string()),
                    ));
                }
                if let Some(a) = p["action"].as_str() {
                    self.drag
                        .as_mut()
                        .unwrap()
                        .0
                        .stdin
                        .as_mut()
                        .unwrap()
                        .write_all(a.as_bytes())
                        .unwrap();
                }
                if p["end"] == true {
                    assert!(self.drag.take().unwrap().0.wait().unwrap().success());
                    return Value::Null;
                }
                json!(self.drag.as_mut().unwrap().line(None))
            }
            _ => panic!("unexpected fixture request {p}"),
        }
    }
}
