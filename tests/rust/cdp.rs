// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
use super::*;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    os::unix::{io::AsRawFd, net::UnixStream, process::CommandExt},
    process::Stdio,
    time::Duration,
};
pub struct Pipe {
    child: Child,
    sock: BufReader<UnixStream>,
    id: u64,
    routes: HashMap<String, (String, String)>,
    errors: HashMap<String, Vec<String>>,
    pub downloads: Vec<Value>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.send("", "Browser.close", json!({}));
        for _ in 0..100 {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Pipe {
    pub fn launch(profile: &Path, headed: bool) -> Self {
        let (local, remote) = UnixStream::pair().unwrap();
        local
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let fd = remote.as_raw_fd();
        let mut cmd = Command::new(env::var("QD_CHROME").unwrap_or_else(|_| "chromium".into()));
        cmd.env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL");
        cmd.args([
            "--remote-debugging-pipe",
            "--no-first-run",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--no-default-browser-check",
            "--disable-background-timer-throttling",
            "--disable-renderer-backgrounding",
            "--disable-backgrounding-occluded-windows",
            "--disable-dev-shm-usage",
            "--host-resolver-rules=MAP * ~NOTFOUND",
            "--disable-gpu",
            "--window-position=0,0",
            "--window-size=800,950",
        ]);
        cmd.env("XDG_CONFIG_HOME", profile.join("config"));
        if env::var("QD_OFFLINE_CONTAINER").as_deref() == Ok("1") {
            cmd.arg("--no-sandbox");
        }
        if !headed {
            cmd.arg("--headless=new");
        }
        cmd.arg(format!("--user-data-dir={}", profile.display()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(move || {
                let d = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 5);
                if d < 0 || libc::dup2(d, 3) < 0 || libc::dup2(d, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(d);
                Ok(())
            });
        }
        let child = cmd.spawn().expect("Launch Chrome or set QD_CHROME");
        drop(remote);
        Self {
            child,
            sock: BufReader::new(local),
            id: 0,
            routes: HashMap::new(),
            errors: HashMap::new(),
            downloads: vec![],
        }
    }
    fn send(&mut self, s: &str, m: &str, p: Value) -> u64 {
        self.id += 1;
        let mut v = json!({"id":self.id,"method":m,"params":p});
        if !s.is_empty() {
            v["sessionId"] = json!(s);
        }
        let mut b = serde_json::to_vec(&v).unwrap();
        b.push(0);
        let w = self.sock.get_mut().write_all(&b);
        if m != "Browser.close" {
            w.unwrap()
        }
        self.id
    }
    pub fn route(&mut self, url: &str, data: &[u8], file: &str) {
        self.routes
            .insert(url.into(), (B64.encode(data), file.into()));
    }
    pub fn call(&mut self, s: &str, m: &str, p: Value) -> Value {
        let id = self.send(s, m, p);
        loop {
            let mut b = vec![];
            self.sock
                .read_until(0, &mut b)
                .unwrap_or_else(|e| panic!("{m}: {e}"));
            b.pop().expect("Chrome closed");
            let mut v: Value = serde_json::from_slice(&b).unwrap();
            if v["id"] == id {
                assert!(v["error"].is_null(), "{m}: {}", v["error"]);
                return v["result"].take();
            }
            let args = &v["params"];
            let sid = v["sessionId"].as_str().unwrap_or("");
            match v["method"].as_str().unwrap_or("") {
                "Fetch.requestPaused" => {
                    let req = &args["requestId"];
                    let url = args["request"]["url"]
                        .as_str()
                        .unwrap()
                        .split('#')
                        .next()
                        .unwrap();
                    if let Some((body, file)) = self.routes.get(url) {
                        let header = if file.is_empty() {
                            json!([{"name":"Content-Type","value":"text/html; charset=utf-8"}])
                        } else {
                            json!([{"name":"Content-Disposition","value":format!("attachment; filename=\"{file}\"")},{"name":"Content-Type","value":"application/octet-stream"}])
                        };
                        self.send(sid,"Fetch.fulfillRequest",json!({"requestId":req,"responseCode":200,"responseHeaders":header,"body":body}));
                    } else {
                        self.send(
                            sid,
                            "Fetch.failRequest",
                            json!({"requestId":req,"errorReason":"BlockedByClient"}),
                        );
                    }
                }
                "Runtime.exceptionThrown" => self
                    .errors
                    .entry(sid.to_owned())
                    .or_default()
                    .push(args["exceptionDetails"]["exception"]["description"].to_string()),
                "Browser.downloadWillBegin" | "Browser.downloadProgress" => {
                    self.downloads.push(args.clone())
                }
                _ => (),
            }
        }
    }
    pub fn page(&mut self, download: &Path) -> Value {
        let ctx = self.call(
            "",
            "Target.createBrowserContext",
            json!({"disposeOnDetach":true}),
        )["browserContextId"]
            .clone();
        self.call("","Browser.setDownloadBehavior",json!({"browserContextId":ctx,"behavior":"allow","downloadPath":download,"eventsEnabled":true}));
        let target = self.call(
            "",
            "Target.createTarget",
            json!({"browserContextId":ctx,"url":"about:blank","newWindow":true}),
        )["targetId"]
            .clone();
        let sid = self.call(
            "",
            "Target.attachToTarget",
            json!({"targetId":target,"flatten":true}),
        )["sessionId"]
            .clone();
        let s = sid.as_str().unwrap();
        for method in ["Fetch.enable", "Page.enable", "Runtime.enable"] {
            self.call(s, method, json!({}));
        }
        json!({"sid":sid,"ctx":ctx,"id":target})
    }
    pub fn navigate(&mut self, s: &str, url: &str) {
        let frame = self.call(s, "Page.navigate", json!({"url":url}));
        assert!(frame["errorText"].is_null(), "{url}: {frame}");
        for _ in 0..600 {
            std::thread::sleep(Duration::from_millis(25));
            let tree = self.call(s, "Page.getFrameTree", json!({}));
            if tree["frameTree"]["frame"]["loaderId"] != frame["loaderId"] {
                continue;
            }
            let r = self.call(
                s,
                "Runtime.evaluate",
                json!({"expression":"document.readyState"}),
            );
            if r["result"]["value"] == "complete" {
                return;
            }
        }
        panic!("Timeout loading {url}");
    }
    pub fn eval(&mut self, s: &str, expression: &str) -> Value {
        let mut r=self.call(s,"Runtime.evaluate",json!({"expression":expression,"returnByValue":true,"awaitPromise":true,"userGesture":true}));
        assert!(
            r["exceptionDetails"].is_null(),
            "Script failed: {}",
            r["exceptionDetails"]["exception"]["description"]
        );
        r["result"]["value"].take()
    }
    pub fn dispatch(&mut self, op: &str, p: &Value, work: &Path) -> Value {
        let s = p["sid"].as_str().unwrap_or("");
        match op {
            "page" => self.page(&work.join("downloads")),
            "close" => self.call(
                "",
                "Target.disposeBrowserContext",
                json!({"browserContextId":p["ctx"]}),
            ),
            "cdp" => {
                let m = p["method"].as_str().unwrap();
                assert!(matches!(
                    m.split('.').next().unwrap(),
                    "Page" | "DOM" | "Runtime" | "Input" | "Emulation" | "Browser"
                ));
                self.call(s, m, p["params"].clone())
            }
            "errors" => json!(self.errors.remove(s).unwrap_or_default()),
            "downloads" => json!(self.downloads),
            "route" => {
                let url = p["url"].as_str().unwrap();
                let mut body = p["body"].as_str().unwrap_or("").to_owned();
                if p["demo"] == true {
                    body = fs::read_to_string("tests/fixtures/qa/Quilldrop Demo.html").unwrap();
                }
                if p["desktop"] == true {
                    body = fs::read_to_string("crates/desktop/web/index.html").unwrap();
                    for (id, replacement) in [
                        ("recipient", r"recipient\((?:null|\{[^{}]*\})\)\.catch"),
                    ] {
                        if let Some(text) = p[id].as_str() {
                            body = regex::Regex::new(replacement)
                                .unwrap()
                                .replace(&body, regex::NoExpand(text))
                                .into_owned();
                        }
                    }
                }
                self.route(url, body.as_bytes(), p["name"].as_str().unwrap_or(""));
                Value::Null
            }
            "goto" => {
                self.navigate(s, p["url"].as_str().unwrap());
                Value::Null
            }
            _ => panic!("Unknown browser operation {op}"),
        }
    }
}
