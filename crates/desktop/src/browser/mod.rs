// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Private CDP transport. Only Quilldrop's child inherits the other end.
#[path = "../../../preflight/src/chat_trust.rs"]
mod chat_trust;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::fd::AsRawFd,
    os::unix::{fs::DirBuilderExt, net::UnixStream, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
type R<T> = Result<T, &'static str>;
pub const HOME: &str = "https://chatgpt.com/codex/cloud";
pub fn thread(url: &str) -> bool {
    let Some(id) = url
        .strip_prefix("https://chatgpt.com/local/")
        .or_else(|| url.strip_prefix("https://chatgpt.com/c/"))
    else {
        return false;
    };
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}
pub fn executable() -> R<PathBuf> {
    let mut paths = vec![
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect::<Vec<_>>();
    if let Some(home) = std::env::var_os("HOME") {
        paths.insert(
            1,
            PathBuf::from(home).join("Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        )
    }
    paths.into_iter().find(|p| p.is_file()).ok_or("missing")
}
pub fn manual(profile: &Path) -> R<Child> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(profile)
        .map_err(|_| "profile")?;
    Command::new(executable()?)
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("https://chatgpt.com/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| "launch")
}
pub struct BrowserProvider {
    child: Child,
    input: BufReader<UnixStream>,
    seq: u64,
    security: Option<Value>,
    pub product: String,
    pub rules: Value,
}
impl BrowserProvider {
    pub fn launch(exe: &Path, profile: &Path, downloads: &Path, rules: Value) -> R<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(profile)
            .map_err(|_| "profile")?;
        let (local, remote) = UnixStream::pair().map_err(|_| "pipe")?;
        let fd = remote.as_raw_fd();
        let mut cmd = Command::new(exe);
        cmd.args([
            "--remote-debugging-pipe",
            "--disable-extensions",
            "--disable-sync",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("--no-startup-window")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        #[cfg(test)]
        cmd.args(["--headless", "--no-sandbox", "--disable-gpu"]);
        unsafe {
            cmd.pre_exec(move || {
                let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 5);
                if copy < 0 || libc::dup2(copy, 3) < 0 || libc::dup2(copy, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(copy);
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|_| "launch")?;
        drop(remote);
        local
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| "pipe")?;
        let mut chrome = Self {
            child,
            input: BufReader::new(local),
            seq: 0,
            security: None,
            product: String::new(),
            rules,
        };
        chrome.product = chrome.call("Browser.getVersion", json!({}), None)
            .map_err(|_| "profile")?["product"].as_str().unwrap_or("unknown").chars().take(80).collect();
        chrome.call(
            "Browser.setDownloadBehavior",
            json!({"behavior":"allow","downloadPath":downloads}),
            None,
        )?;
        Ok(chrome)
    }
    #[cfg(test)]
    pub fn test_security_event(&mut self, target: &str) {
        let session = self
            .call(
                "Target.attachToTarget",
                json!({"targetId":target,"flatten":true}),
                None,
            )
            .unwrap();
        let sid = session["sessionId"].as_str().unwrap();
        self.security = None;
        assert_eq!(self.trusted(), Err("noCertificate"));
        self.call("Security.enable", json!({}), Some(sid)).unwrap();
        for _ in 0..10 {
            if self.security.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            self.call("Page.getFrameTree", json!({}), Some(sid))
                .unwrap();
        }
        assert!(
            self.security.is_some(),
            "Chrome did not emit the expected security event"
        );
        assert_eq!(self.trusted(), Err("tls"), "Never trust a blank target");
        self.call("Target.detachFromTarget", json!({"sessionId":sid}), None)
            .unwrap();
    }
    #[cfg(test)]
    pub fn close_for_test(&mut self) {
        let _ = self.call("Browser.close", json!({}), None);
        for _ in 0..200 {
            if !self.alive() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("Chrome did not exit within 10 seconds");
    }
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    fn call(&mut self, method: &str, params: Value, session: Option<&str>) -> R<Value> {
        self.seq += 1;
        let mut request = json!({"id":self.seq,"method":method,"params":params});
        if let Some(s) = session {
            request["sessionId"] = json!(s)
        }
        write!(self.input.get_mut(), "{request}\0").map_err(|_| "closed")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or("timeout")?;
            self.input
                .get_ref()
                .set_read_timeout(Some(left))
                .map_err(|_| "closed")?;
            let mut bytes = Vec::new();
            (&mut self.input)
                .take(4_194_304)
                .read_until(0, &mut bytes)
                .map_err(|_| "timeout")?;
            if bytes.pop() != Some(0) {
                return Err("closed");
            }
            let mut response: Value = serde_json::from_slice(&bytes).map_err(|_| "pipe")?;
            if session.is_some()
                && response["sessionId"].as_str() == session
                && response["method"] == "Security.visibleSecurityStateChanged"
            {
                self.security = Some(response["params"]["visibleSecurityState"].take());
            }
            if response["id"] == self.seq {
                if response.get("error").is_some() {
                    return Err("changed");
                }
                return Ok(response["result"].take());
            }
        }
    }
    pub fn open(&mut self, url: &str) -> R<String> {
        self.call("Target.createTarget", json!({"url":url}), None)?["targetId"]
            .as_str()
            .map(str::to_owned)
            .ok_or("closed")
    }
    // Only the native preview verifier supplies this URL. Never navigate the
    // chat target. A login interstitial must remain available to the user.
    pub fn preview_download(&mut self, url: &str) -> R<()> {
        let target = self.call(
            "Target.createTarget",
            json!({"url":"about:blank","background":false}),
            None,
        )?["targetId"]
            .as_str()
            .ok_or("tab")?
            .to_owned();
        let attached = self.call(
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
            None,
        )?;
        let session = attached["sessionId"].as_str().ok_or("tab")?;
        // Focus before navigating so even the first sign-in frame is visible.
        let navigation = (|| {
            self.call("Target.activateTarget", json!({"targetId":target}), None)?;
            self.call("Page.bringToFront", json!({}), Some(session))?;
            self.call("Page.navigate", json!({"url":url}), Some(session))
        })();
        let _ = self.call(
            "Target.detachFromTarget",
            json!({"sessionId":session}),
            None,
        );
        let result = navigation?;
        if result["isDownload"] == true {
            // The verifier still waits for the exact signed file on disk.
            let _ = self.call("Target.closeTarget", json!({"targetId":target}), None);
        } else {
            // A redirect may require sign-in. Keep interstitials and errors visible.
            self.call("Target.activateTarget", json!({"targetId":target}), None)?;
            if result["errorText"]
                .as_str()
                .is_some_and(|e| !e.is_empty() && e != "net::ERR_ABORTED")
            {
                return Err("network");
            }
        }
        Ok(())
    }
    pub fn pages(&mut self) -> R<Vec<Value>> {
        let targets = self.call("Target.getTargets", json!({}), None)?;
        Ok(targets["targetInfos"]
            .as_array()
            .ok_or("closed")?
            .iter()
            .filter(|v| v["type"] == "page")
            .map(|v| {
                let url = v["url"]
                    .as_str()
                    .unwrap_or_default()
                    .split(['?', '#'])
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches('/');
                let url = if thread(url)
                    || matches!(
                        url,
                        HOME | "https://chatgpt.com" | "https://chatgpt.com/codex"
                    ) {
                    url
                } else {
                    ""
                };
                json!({"id":v["targetId"],"url":url})
            })
            .collect())
    }
    fn trusted(&self) -> R<()> {
        let state = self.security.as_ref().ok_or("noCertificate")?;
        chat_trust::validate(state, rustls_pki_types::UnixTime::now())
    }
    pub fn action(&mut self, target: &str, mut action: Value, paths: &[PathBuf]) -> R<Value> {
        let pages = self.pages()?;
        let page = pages.iter().find(|p| p["id"] == target).ok_or("tab")?;
        if page["url"] == "" {
            return Ok(json!({"state":"login"}));
        }
        if page["url"] != action["url"] {
            return Ok(json!({"state":"moved","url":page["url"]}));
        }
        let attachment = self.call(
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
            None,
        )?;
        let sid = attachment["sessionId"].as_str().ok_or("tab")?;
        let result = (|| {
            self.security = None;
            self.call("Security.enable", json!({}), Some(sid))
                .map_err(|_| "noCertificate")?;
            let frame = self.call("Page.getFrameTree", json!({}), Some(sid))?;
            if frame["frameTree"]["frame"]["unreachableUrl"].is_string() {
                return Ok(json!({"state":"network"}));
            }
            let doc = &frame["frameTree"]["frame"];
            if !doc["url"]
                .as_str()
                .is_some_and(|u| u.starts_with("https://chatgpt.com/"))
            {
                return Err("changed");
            }
            let loader = doc["loaderId"].as_str().ok_or("changed")?;
            for _ in 0..8 {
                if self.security.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
                self.call("Page.getFrameTree", json!({}), Some(sid))?;
            }
            self.trusted()?;
            if action["kind"] == "focus" {
                self.call("Target.activateTarget", json!({"targetId":target}), None)?;
                return Ok(json!({"state":"focused"}));
            }
            let world = self.call(
                "Page.createIsolatedWorld",
                json!({"frameId":frame["frameTree"]["frame"]["id"],"worldName":"Quilldrop"}),
                Some(sid),
            )?;
            let context = &world["executionContextId"];
            let current = self.call("Page.getFrameTree", json!({}), Some(sid))?;
            if current["frameTree"]["frame"]["loaderId"] != loader {
                return Err("changed");
            }
            let script = include_str!("browser.js");
            let evaluate = |this: &mut Self, a: &Value| -> R<Value> {
                this.trusted()?;
                let expression = format!("({script})({a},{})", this.rules);
                let r=this.call("Runtime.evaluate",json!({"expression":expression,"contextId":context,"returnByValue":true,"userGesture":true}),Some(sid))?;
                this.trusted()?;
                if r.get("exceptionDetails").is_some() {
                    return Err("layout");
                }
                Ok(r["result"]["value"].clone())
            };
            let status = evaluate(self, &action)?;
            if status["state"] != "attach" {
                return Ok(status);
            }
            if paths.is_empty() {
                return Err("files");
            }
            let node = self.call(
                "Runtime.evaluate",
                json!({"expression":"globalThis.qdInput","contextId":context}),
                Some(sid),
            )?;
            self.trusted()?;
            self.call(
                "DOM.setFileInputFiles",
                json!({"files":paths,"objectId":node["result"]["objectId"]}),
                Some(sid),
            )?;
            action["kind"] = json!("fill");
            evaluate(self, &action)
        })();
        let _ = self.call("Target.detachFromTarget", json!({"sessionId":sid}), None);
        result
    }
}
impl Drop for BrowserProvider {
    fn drop(&mut self) {
        let _ = write!(
            self.input.get_mut(),
            "{{\"id\":0,\"method\":\"Browser.close\"}}\0"
        );
        let _ = self.input.get_ref().shutdown(std::net::Shutdown::Both);
    }
}
