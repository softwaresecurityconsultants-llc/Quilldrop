// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Receiver QA uses the project's existing Rust dependencies; no Python or new runtime language.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Output, Stdio},
    time::Instant,
};
fn root() -> PathBuf {
    Path::new("receiver-java")
        .canonicalize()
        .expect("Run from the Quilldrop source root")
}
fn options(args: &[String]) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let k = args[i].clone();
        if k == "--no-agent" {
            m.insert(k, "1".into());
            i += 1;
        } else {
            assert!(i + 1 < args.len(), "Missing {k}");
            m.insert(k, args[i + 1].clone());
            i += 2;
        }
    }
    m
}
fn need<'a>(m: &'a BTreeMap<String, String>, k: &str) -> &'a str {
    m.get(k).unwrap_or_else(|| panic!("Missing {k}"))
}
fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}
fn run(mut c: Command) -> Output {
    let o = c.output().expect("Start test command");
    o
}
fn ok(o: Output) -> String {
    assert!(
        o.status.success(),
        "{}\n{}",
        text(&o),
        String::from_utf8_lossy(&o.stderr)
    );
    text(&o)
}
fn write_json(p: &Path, v: &Value) {
    fs::write(p, serde_json::to_string_pretty(v).unwrap() + "\n").unwrap();
}
fn token() -> String {
    fs::read_to_string("/proc/sys/kernel/random/uuid")
        .unwrap()
        .trim()
        .into()
}
fn clean_env(c: &mut Command, id: &str) {
    c.env("CODEX_THREAD_ID", id)
        .env_remove("QUILLDROP_MAC_PUBLIC");
}
fn fixture(p: &Path, java: &str, cwd: &Path, args: &[&str]) -> String {
    let mut c = Command::new(java);
    c.args([
        "-cp",
        &format!(
            "{}:{}",
            p.join("build/fixtures").display(),
            p.join("build/original").display()
        ),
        "ReceiverFixture",
    ])
    .args(args)
    .current_dir(cwd)
    .env_remove("QUILLDROP_MAC_PUBLIC");
    ok(run(c))
}
fn agent(p: &Path, label: &str) -> String {
    format!("-javaagent:{}/lib/jacoco-agent.jar=destfile={}/build/{label}.exec,append=true,inclnolocationclasses=true,includes=Receiver*",p.display(),p.display())
}
struct Process {
    child: Child,
    out: BufReader<ChildStdout>,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Process {
    fn start(c: &mut Command) -> Self {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Self { child, out }
    }
    fn line(&mut self) -> String {
        let mut s = String::new();
        assert!(
            self.out.read_line(&mut s).unwrap() > 0,
            "Receiver closed stdout"
        );
        s.trim().into()
    }
    fn send(&mut self, v: Value) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "{v}").unwrap();
        serde_json::from_str(&self.line()).unwrap()
    }
    fn finish(&mut self) {
        self.child.stdin.take();
        assert!(self.child.wait().unwrap().success());
        let mut e = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut e)
            .unwrap();
        assert!(e.is_empty(), "{e}");
    }
}
struct Target {
    p: PathBuf,
    java: String,
    classes: PathBuf,
    label: String,
    no_agent: bool,
    jar: Option<PathBuf>,
}
impl Target {
    fn from(m: &BTreeMap<String, String>) -> Self {
        let p = root();
        Self {
            java: need(m, "--java").into(),
            classes: p.join(need(m, "--classes")),
            label: need(m, "--label").into(),
            no_agent: m.contains_key("--no-agent"),
            jar: m.get("--jar").map(|s| p.join(s)),
            p,
        }
    }
    fn command(&self, cwd: &Path, id: &str) -> Command {
        let mut c = Command::new(&self.java);
        if !self.no_agent {
            c.arg(agent(&self.p, &format!("{}-cli", self.label)));
        }
        if let Some(jar) = &self.jar {
            c.arg("-jar").arg(jar);
        } else {
            c.arg("-cp").arg(&self.classes).arg("Receiver");
        }
        c.current_dir(cwd);
        clean_env(&mut c, id);
        c
    }
    fn blocked(&self, cwd: &Path, id: &str, args: &[&str], reason: &str, pin: Option<&str>) {
        let mut c = self.command(cwd, id);
        c.args(args);
        if let Some(pin) = pin {
            c.env("QUILLDROP_MAC_PUBLIC", pin);
        }
        let o = run(c);
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(text(&o), "");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr),
            format!("QD_BLOCKED_1 {reason}\n")
        );
    }
}
fn http(path: &str) -> (u32, Value) {
    let mut c = Command::new("curl");
    c.args([
        "-q",
        "--noproxy",
        "*",
        "--max-time",
        "10",
        "-s",
        "-w",
        "\n%{http_code}",
        &format!("http://127.0.0.1:3000{path}"),
    ]);
    let output = run(c);
    assert!(output.status.success());
    let raw = String::from_utf8_lossy(&output.stdout);
    let raw = raw.trim_end();
    let (body, status) = raw.rsplit_once('\n').unwrap();
    (
        status.parse().unwrap(),
        serde_json::from_str(body).unwrap_or(Value::Null),
    )
}
fn cli(m: &BTreeMap<String, String>) {
    let t = Target::from(m);
    let w = tempfile::Builder::new()
        .prefix("cli-")
        .tempdir_in(t.p.join("build"))
        .unwrap();
    let cwd = w.path();
    let id = token();
    let mut checks = vec![];
    for (args, reason) in [
        (vec![], "RUNTIME"),
        (vec!["unknown"], "RUNTIME"),
        (vec!["pair", "bad"], "STORAGE"),
        (vec!["check"], "STORAGE"),
    ] {
        t.blocked(cwd, &id, &args, reason, None);
        checks.push(format!("main {args:?}"));
    }
    t.blocked(cwd, "", &["check"], "CODEX", None);
    checks.push("missing thread".into());
    fs::write(
        cwd.join("profile.json"),
        json!({"storageRoot":cwd}).to_string(),
    )
    .unwrap();
    t.blocked(cwd, &id, &["check"], "STORAGE", None);
    checks.push("reject non-tmpfs".into());
    let store = tempfile::Builder::new()
        .prefix("receiver-qa-")
        .tempdir_in("/dev/shm")
        .unwrap();
    let storage = store.path().to_str().unwrap();
    let expected = fixture(&t.p, &t.java, cwd, &["init", storage]);
    let mut c = t.command(cwd, &id);
    c.arg("check");
    let o = run(c);
    assert!(o.status.success());
    assert_eq!(text(&o), "QD_READY_1");
    assert!(o.stderr.is_empty());
    checks.push("main check success".into());
    t.blocked(cwd, &id, &["pair", &"0".repeat(64)], "VERIFY", None);
    checks.push("wrong fingerprint".into());
    let mut c = t.command(cwd, &id);
    c.args(["pair", &expected]);
    let mut proc = Process::start(&mut c);
    assert_eq!(
        serde_json::from_str::<Value>(&proc.line()).unwrap(),
        json!({"ready":true})
    );
    let proof: Value = serde_json::from_str(&fixture(&t.p, &t.java, cwd, &["proof"])).unwrap();
    assert_eq!(proof["ready"], "QD_READY_1");
    assert_eq!(
        proc.send(json!({"op":"open","paths":[]})),
        json!({"error":"Operation failed"})
    );
    assert_eq!(
        proc.send(json!({"op":"reply","id":"missing","text":"x"})),
        json!({"error":"Operation failed"})
    );
    fixture(&t.p, &t.java, cwd, &["request"]);
    let opened = proc.send(json!({"op":"open","paths":["request.asc"]}));
    assert_eq!(opened["text"], "CLI hello 😀");
    assert_eq!(opened["sequence"], 1);
    assert_eq!(
        proc.send(json!({"op":"resume"})),
        json!({"pending":[{"id":opened["id"],"sequence":1}]})
    );
    let report = proc.send(json!({"op":"reply","id":opened["id"],"text":"CLI reply"}));
    let reply = fs::read_dir(cwd)
        .unwrap()
        .map(|x| x.unwrap().path())
        .find(|x| x.to_string_lossy().ends_with("reply-0001.1.asc"))
        .unwrap();
    let v: Value = serde_json::from_str(&fixture(
        &t.p,
        &t.java,
        cwd,
        &["verify", reply.to_str().unwrap(), "reply"],
    ))
    .unwrap();
    assert_eq!(v["body"], "CLI reply");
    assert_eq!(
        proc.send(json!({"op":"open","paths":["request.asc"]})),
        report
    );
    assert_eq!(proc.send(json!({"op":"resume"})), json!({"pending":[]}));
    fixture(&t.p, &t.java, cwd, &["end"]);
    assert_eq!(
        proc.send(json!({"op":"end","path":"end.asc"})),
        json!({"ended":true})
    );
    proc.finish();
    let cleanup = fs::read_dir(cwd)
        .unwrap()
        .map(|x| x.unwrap().path())
        .find(|x| x.to_string_lossy().ends_with("cleanup.asc"))
        .unwrap();
    let v: Value = serde_json::from_str(&fixture(
        &t.p,
        &t.java,
        cwd,
        &["verify", cleanup.to_str().unwrap(), "cleanup"],
    ))
    .unwrap();
    assert_eq!(v["removed"], true);
    assert_eq!(fs::read_dir(store.path()).unwrap().count(), 0);
    checks.extend(
        [
            "pair proof",
            "open request",
            "resume",
            "reply decrypt",
            "replay request",
            "end cleanup",
        ]
        .map(String::from),
    );
    for p in fs::read_dir(cwd)
        .unwrap()
        .map(|x| x.unwrap().path())
        .filter(|x| {
            x.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("Quilldrop-")
        })
    {
        fs::remove_file(p).unwrap();
    }
    let expected = fixture(&t.p, &t.java, cwd, &["init", storage, "identity"]);
    t.blocked(cwd, &id, &["pair", &expected], "VERIFY", Some("wrong-pin"));
    checks.push("pinned identity mismatch".into());
    for name in ["Receiver.java", "README.txt", "Protocol.txt"] {
        fs::write(cwd.join(name), format!("fixture {name}")).unwrap();
    }
    let host = format!("{}--3000--preview.chatgpt.site", "a".repeat(32));
    let mut c = t.command(cwd, &id);
    c.args(["bridge", &host, &expected]);
    let mut proc = Process::start(&mut c);
    assert_eq!(
        serde_json::from_str::<Value>(&proc.line()).unwrap(),
        json!({"ready":true})
    );
    let connected = proc.line();
    assert!(connected.starts_with(&format!("QD_CONNECT {host} ")));
    let nonce = "a".repeat(64);
    let (status, body) = http(&format!("/download/{nonce}"));
    assert_eq!(status, 200);
    let body: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["nonce"], nonce);
    assert_eq!(body["pairing"]["ready"], "QD_READY_1");
    assert_eq!(http("/invalid").0, 404);
    assert_eq!(http(&format!("/accept/{nonce}/{}", "a".repeat(86))).0, 404);
    let signature = fixture(&t.p, &t.java, cwd, &["accept", &nonce]);
    assert_eq!(http(&format!("/accept/{nonce}/{signature}")).0, 200);
    fixture(&t.p, &t.java, cwd, &["end"]);
    let external = t.p.join("build").join(format!("end-{}.asc", token()));
    fs::rename(cwd.join("end.asc"), &external).unwrap();
    for name in ["sender-ec.key", "sender-rsa.key", "request.asc"] {
        let _ = fs::remove_file(cwd.join(name));
    }
    assert_eq!(
        proc.send(json!({"op":"end","path":external})),
        json!({"ended":true})
    );
    proc.finish();
    fs::remove_file(external).unwrap();
    assert!(!cwd.exists());
    checks.extend(
        [
            "bridge start",
            "download envelope",
            "invalid HTTP",
            "invalid accept",
            "authenticated accept",
            "bridge cleanup",
        ]
        .map(String::from),
    );
    let output =
        t.p.join("build")
            .join(format!("Quilldrop-{}-files", expected[..16].to_lowercase()));
    fs::remove_dir_all(output).unwrap();
    let result = json!({"label":t.label,"checks":checks.len(),"passed":checks});
    write_json(
        &t.p.join("build").join(format!("{}-cli.json", t.label)),
        &result,
    );
    println!("{result}");
}
fn shell(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}
fn probes(m: &BTreeMap<String, String>) {
    let t = Target::from(m);
    let id = token();
    let cp = format!(
        "{}:{}",
        t.classes.display(),
        t.p.join("build/probes").display()
    );
    let mut words = vec![t.java.clone()];
    if !t.no_agent {
        words.push(agent(&t.p, &format!("{}-probes", t.label)));
    }
    words.extend([
        "-cp".into(),
        cp.clone(),
        "ReceiverProbe".into(),
        "echo".into(),
    ]);
    let mut c = Command::new("script");
    c.args([
        "--quiet",
        "--return",
        "--command",
        &words.iter().map(|x| shell(x)).collect::<Vec<_>>().join(" "),
        "/dev/null",
    ])
    .current_dir(&t.p)
    .stdin(Stdio::null());
    clean_env(&mut c, &id);
    let echo = ok(run(c));
    assert!(echo.contains("ECHO_RESTORED"));
    let w = tempfile::Builder::new()
        .prefix("timer-")
        .tempdir_in(t.p.join("build"))
        .unwrap();
    let store = tempfile::Builder::new()
        .prefix("receiver-timer-")
        .tempdir_in("/dev/shm")
        .unwrap();
    let fingerprint = fixture(
        &t.p,
        &t.java,
        w.path(),
        &["init", store.path().to_str().unwrap()],
    );
    for name in ["Receiver.java", "README.txt", "Protocol.txt"] {
        fs::write(w.path().join(name), "timer fixture").unwrap();
    }
    let invoke = |mode: &str, cwd: &Path, extra: Option<&str>| {
        let mut c = Command::new(&t.java);
        if !t.no_agent {
            c.arg(agent(&t.p, &format!("{}-probes", t.label)));
        }
        c.args(["-cp", &cp, "ReceiverProbe", mode]);
        if let Some(x) = extra {
            c.arg(x);
        }
        c.current_dir(cwd);
        clean_env(&mut c, &id);
        ok(run(c))
    };
    assert!(invoke("timer", w.path(), Some(&fingerprint)).contains("TIMER_CLOSED"));
    assert_eq!(fs::read_dir(store.path()).unwrap().count(), 0);
    assert!(invoke("exit", &t.p, None).contains("EXIT_INTERCEPTED"));
    let result = json!({"passed":["terminal echo disabled and restored through PTY","scheduled timer task closes listener","main exit intercepted to cover finally"]});
    write_json(
        &t.p.join("build").join(format!("{}-probes.json", t.label)),
        &result,
    );
    println!("{result}");
}
fn decode_unicode(s: &str) -> String {
    regex::Regex::new(r"\\u+([0-9a-fA-F]{4})")
        .unwrap()
        .replace_all(s, |m: &regex::Captures| {
            char::from_u32(u32::from_str_radix(&m[1], 16).unwrap())
                .unwrap()
                .to_string()
        })
        .into_owned()
}
fn protection(m: &BTreeMap<String, String>) {
    let p = root();
    let java = need(m, "--java");
    let javac = need(m, "--javac");
    let invoke = |classes: &str, opts: &[String]| {
        let mut c = Command::new(java);
        c.args(opts)
            .arg("-cp")
            .arg(p.join(classes))
            .arg("Receiver")
            .current_dir(&p);
        run(c)
    };
    let mut passed = vec![];
    let o = invoke("build/protected", &[]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&o.stderr), "QD_BLOCKED_1 RUNTIME\n");
    passed.push("normal execution preserves behavior".to_owned());
    for option in [
        "-verbose:class".into(),
        "-Xlog:class+load=info".into(),
        "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0".into(),
        "-Xms32m".into(),
        "-Dexample=1".into(),
        format!(
            "-javaagent:{}=destfile={}",
            p.join("lib/jacoco-agent.jar").display(),
            p.join("build/rejected-agent.exec").display()
        ),
        "-XX:+DisableAttachMechanism".into(),
        "--add-modules=ALL-DEFAULT".into(),
    ] {
        let o = invoke("build/protected", &[option.clone()]);
        assert!(!o.status.success());
        assert!(
            String::from_utf8_lossy(&o.stderr)
                .contains("JVM options are prohibited when tamper protection is enabled"),
            "{option}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        passed.push(format!("reject {option}"));
    }
    let o = invoke("build/obfuscated", &["-verbose:class".into()]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "QD_BLOCKED_1 RUNTIME\n");
    passed.push("explicit unprotected variant accepts verbose".into());
    let source = decode_unicode(
        &fs::read_to_string(p.join("build/protected-source/Receiver.java")).unwrap(),
    );
    let pattern=regex::Regex::new(r#"(String\.join\([A-Za-z_$][A-Za-z0-9_$]*\.[A-Za-z_$][A-Za-z0-9_$]*\(new int\[\]\{\}\),new String\[\]\{)((?:"[A-Za-z0-9+/=]+",?)+)(\}\))"#).unwrap();
    let captures = pattern.captures(&source).expect("encoded payload");
    let strings = regex::Regex::new(r#""([A-Za-z0-9+/=]+)""#).unwrap();
    let encoded = strings
        .captures_iter(&captures[2])
        .map(|m| m[1].to_owned())
        .collect::<String>();
    let packed = B64
        .decode(encoded)
        .unwrap()
        .into_iter()
        .map(|x| x ^ 167)
        .collect::<Vec<_>>();
    let mut raw = vec![];
    flate2::read::ZlibDecoder::new(&packed[..])
        .read_to_end(&mut raw)
        .unwrap();
    let index = raw.windows(13).position(|x| x == b"Receiver.java").unwrap();
    raw[index + 12] = b'b';
    let mut zip = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zip.write_all(&raw).unwrap();
    let hidden = zip
        .finish()
        .unwrap()
        .into_iter()
        .map(|x| x ^ 167)
        .collect::<Vec<_>>();
    let encoded = B64.encode(hidden);
    let chunks = encoded
        .as_bytes()
        .chunks(12000)
        .map(|x| format!("\"{}\"", std::str::from_utf8(x).unwrap()))
        .collect::<Vec<_>>()
        .join(",");
    let replacement = format!("{}{}{}", &captures[1], chunks, &captures[3]);
    let matched = captures.get(0).unwrap();
    let changed = format!(
        "{}{}{}",
        &source[..matched.start()],
        replacement,
        &source[matched.end()..]
    );
    let dir = p.join("build/tampered-source");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("Receiver.java"), changed).unwrap();
    let mut c = Command::new(javac);
    c.args(["--release", "11", "-d"])
        .arg(p.join("build/tampered"))
        .arg(dir.join("Receiver.java"));
    ok(run(c));
    let o = invoke("build/tampered", &[]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("Payload integrity check failed"));
    passed.push("modified payload digest rejected".into());
    let result = json!({"passed":passed});
    write_json(&p.join("build/protection-results.json"), &result);
    println!("{result}");
}
fn report() {
    let p = root();
    let mut result = json!({});
    let units = regex::Regex::new(r"\[\s*(\d+) tests successful").unwrap();
    let counters =
        regex::Regex::new(r#"<counter type="([^"]+)" missed="([0-9]+)" covered="([0-9]+)"/>"#)
            .unwrap();
    for variant in [
        "original",
        "obfuscated",
        "protected",
        "layered",
        "layered-protected",
    ] {
        let unit = fs::read_to_string(p.join(format!("build/{variant}-tests.txt"))).unwrap();
        let n: u64 = units.captures(&unit).unwrap()[1].parse().unwrap();
        let cli: Value =
            serde_json::from_slice(&fs::read(p.join(format!("build/{variant}-cli.json"))).unwrap())
                .unwrap();
        let probes: Value = serde_json::from_slice(
            &fs::read(p.join(format!("build/{variant}-probes.json"))).unwrap(),
        )
        .unwrap();
        let mut coverage = Value::Null;
        if ["original", "obfuscated"].contains(&variant) {
            let xml = fs::read_to_string(p.join(format!("build/coverage-{variant}.xml"))).unwrap();
            coverage = json!({});
            for c in counters.captures_iter(&xml) {
                let missed: u64 = c[2].parse().unwrap();
                let covered: u64 = c[3].parse().unwrap();
                coverage[&c[1]] = json!({"covered":covered,"missed":missed,"percent":(10000.0*covered as f64/(covered+missed) as f64).round()/100.0});
            }
        }
        result[variant] = json!({"unit_tests":n,"cli_checks":cli["checks"],"probes":probes["passed"].as_array().unwrap().len(),"coverage":coverage});
    }
    let checks: Value =
        serde_json::from_slice(&fs::read(p.join("build/protection-results.json")).unwrap())
            .unwrap();
    result["protection_checks"] = json!(checks["passed"].as_array().unwrap().len());
    result["original_sha256"] = json!(ring::digest::digest(
        &ring::digest::SHA256,
        &fs::read(p.join("original/Receiver.java")).unwrap()
    )
    .as_ref()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect::<String>());
    write_json(&p.join("TEST_RESULTS.json"), &result);
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
}
fn main() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let mode = args
        .first()
        .expect("cli, probes, protection, report or benchmark");
    let m = options(&args[1..]);
    match mode.as_str() {
        "cli" => cli(&m),
        "probes" => probes(&m),
        "protection" => protection(&m),
        "report" => report(),
        "benchmark" => benchmark(&m),
        "handshakes" => handshakes(),
        _ => panic!("Unknown receiver QA mode"),
    }
}
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}
fn benchmark(m: &BTreeMap<String, String>) {
    let p = root();
    let java = need(m, "--java");
    let javac = need(m, "--javac");
    let forks: usize = m.get("--forks").map(|v| v.parse().unwrap()).unwrap_or(2);
    let mut c = Command::new(javac);
    c.args(["--release", "11", "-d"])
        .arg(p.join("build/benchmarks"))
        .arg(p.join("tests/ReceiverBenchmark.java"));
    ok(run(c));
    let variants = [
        ("original", "build/original", None),
        (
            "obfuscated",
            "build/obfuscated",
            Some("dist/plain/mapping.properties"),
        ),
        (
            "protected",
            "build/runtime/classes",
            Some("build/runtime/mapping.properties"),
        ),
        (
            "three_levels",
            "build/layered",
            Some("build/layered-source/mapping.properties"),
        ),
    ];
    let mut result = json!({"methodology":{"forks_per_variant":forks,"samples_per_workload_per_fork":5,"startup_samples":7,"jvm_options":[],"notes":["Directional microbenchmark, not JMH.","Same cached reflective entry harness; key generation and class loading excluded from warm timings.","Thread allocation is allocated bytes, not retained heap.","One benchmark JVM at a time; no agents or tuning flags."]},"variants":{}});
    for (label, dir, _) in variants {
        let mut pack = Command::new(java);
        pack.arg("-cp")
            .arg(p.join("build/cli-tool"))
            .arg("PackReceiver")
            .arg(p.join(dir))
            .arg(p.join(format!("dist/receiver-{label}.jar")));
        ok(run(pack));
        let bytes = fs::read_dir(p.join(dir))
            .unwrap()
            .map(|x| x.unwrap().path())
            .filter(|x| x.extension().is_some_and(|v| v == "class"))
            .map(|x| fs::metadata(x).unwrap().len())
            .sum::<u64>();
        result["variants"][label] = json!({"forks":[],"startup_ms":[],"runtime_class_bytes":bytes,"runtime_jar_bytes":fs::metadata(p.join(format!("dist/receiver-{label}.jar"))).unwrap().len()});
    }
    let work = tempfile::Builder::new()
        .prefix("perf-")
        .tempdir_in(p.join("build"))
        .unwrap();
    let storage = tempfile::Builder::new()
        .prefix("receiver-perf-")
        .tempdir_in("/dev/shm")
        .unwrap();
    fs::write(
        work.path().join("profile.json"),
        json!({"storageRoot":storage.path()}).to_string(),
    )
    .unwrap();
    let id = token();
    for sample in 0..7 {
        for index in 0..4 {
            let (label, dir, _) = variants[(index + sample) % 4];
            let mut c = Command::new(java);
            c.arg("-cp")
                .arg(p.join(dir))
                .args(["Receiver", "check"])
                .current_dir(work.path());
            clean_env(&mut c, &id);
            let start = Instant::now();
            let o = run(c);
            let millis = start.elapsed().as_secs_f64() * 1000.0;
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            assert_eq!(text(&o), "QD_READY_1");
            result["variants"][label]["startup_ms"]
                .as_array_mut()
                .unwrap()
                .push(json!(millis));
        }
    }
    for fork in 0..forks {
        for index in 0..4 {
            let (label, dir, map) = variants[(index + fork + 2) % 4];
            let cp = format!(
                "{}:{}",
                p.join(dir).display(),
                p.join("build/benchmarks").display()
            );
            let mut c = Command::new(java);
            c.args(["-cp", &cp, "ReceiverBenchmark"])
                .current_dir(&p)
                .env_remove("RECEIVER_MAPPING");
            if let Some(map) = map {
                c.env("RECEIVER_MAPPING", p.join(map));
            }
            clean_env(&mut c, &id);
            let data: Value = serde_json::from_str(&ok(run(c))).unwrap();
            result["variants"][label]["forks"]
                .as_array_mut()
                .unwrap()
                .push(data);
            println!("Measured {label} fork {}", fork + 1);
        }
    }
    for (label, _, _) in variants {
        let data = &mut result["variants"][label];
        data["startup_median_ms"] = json!(median(
            data["startup_ms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_f64().unwrap())
                .collect()
        ));
        let names = data["forks"][0]["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let mut ops = json!({});
        for name in names {
            let rows = data["forks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    f["operations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|x| x["name"] == name)
                        .unwrap()
                })
                .collect::<Vec<_>>();
            ops[&name] = json!({"median_ns_per_op":median(rows.iter().map(|x|x["median_ns_per_op"].as_f64().unwrap()).collect()),"median_bytes_per_op":median(rows.iter().map(|x|x["median_bytes_per_op"].as_f64().unwrap()).collect())});
        }
        data["operations"] = ops;
    }
    let names = result["variants"]["original"]["operations"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    for (label, _, _) in variants {
        for name in &names {
            let ratio = result["variants"][label]["operations"][name]["median_ns_per_op"]
                .as_f64()
                .unwrap()
                / result["variants"]["original"]["operations"][name]["median_ns_per_op"]
                    .as_f64()
                    .unwrap();
            result["variants"][label]["operations"][name]["time_ratio_vs_original"] = json!(ratio);
        }
    }
    write_json(&p.join("PERFORMANCE.json"), &result);
    let mut md=format!("# Performance measurements\n\nJava 11; {forks} JVM forks per variant; five timed samples per workload per fork. Startup uses seven fresh JVMs per variant. No tuning flags or agents. Directional measurements, not JMH.\n\n| Variant | Startup check, ms | Runtime JAR, KiB |\n| --- | ---: | ---: |\n");
    for (label, _, _) in variants {
        let data = &result["variants"][label];
        md += &format!(
            "| {label} | {:.1} | {:.1} |\n",
            data["startup_median_ms"].as_f64().unwrap(),
            data["runtime_jar_bytes"].as_u64().unwrap() as f64 / 1024.0
        );
    }
    md+="\n| Operation | Original, µs/op | Obfuscated, µs/op | Protected, µs/op | Three levels, µs/op | Protected / original |\n| --- | ---: | ---: | ---: | ---: | ---: |\n";
    for name in &names {
        md += &format!("| {name} |");
        for (label, _, _) in variants {
            md += &format!(
                " {:.2} |",
                result["variants"][label]["operations"][name]["median_ns_per_op"]
                    .as_f64()
                    .unwrap()
                    / 1000.0
            );
        }
        md += &format!(
            " {:.2}× |\n",
            result["variants"]["protected"]["operations"][name]["time_ratio_vs_original"]
                .as_f64()
                .unwrap()
        );
    }
    md+="\n| Operation | Original allocation, bytes/op | Obfuscated | Protected | Three levels |\n| --- | ---: | ---: | ---: | ---: |\n";
    for name in &names {
        md += &format!("| {name} |");
        for (label, _, _) in variants {
            md += &format!(
                " {:.0} |",
                result["variants"][label]["operations"][name]["median_bytes_per_op"]
                    .as_f64()
                    .unwrap()
            );
        }
        md.push('\n');
    }
    md+="\nJSON and generic hashing/encoding utilities use direct standard-library calls in the balanced profiles. Sensitive seal/unpack, signing, encryption, storage and session flow remain obfuscated. SHA-256 algorithms and validation behavior are unchanged. Thread allocation is not retained heap or peak RSS. Key generation, GUI and transport are excluded from warm operation timings. Full samples are in PERFORMANCE.json.\n";
    fs::write(p.join("PERFORMANCE.md"), &md).unwrap();
    println!("{md}");
}

fn handshakes() {
    let p = root();
    let pattern = regex::Regex::new(r"Handshake milliseconds: ([0-9]+)").unwrap();
    let mut result = json!({"definition":"Java process launch through verified receiver proof in the local GUI fixture; excludes external network and model latency.","profiles":{}});
    let mut md=String::from("# Handshake timing\n\nJava process launch through verified receiver proof in the local GUI fixture. This excludes network/model latency. RSA key-generation variability is included.\n\n| Profile | Samples | Median, seconds | Min | Max |\n| --- | ---: | ---: | ---: | ---: |\n");
    for profile in ["unprotected", "obfuscated", "protected"] {
        let raw = fs::read_to_string(p.join(format!("build/handshake-{profile}.txt"))).unwrap();
        let samples = pattern
            .captures_iter(&raw)
            .map(|m| m[1].parse::<f64>().unwrap() / 1000.0)
            .collect::<Vec<_>>();
        assert!(!samples.is_empty());
        assert!(!raw.contains("local\tFAIL"));
        let med = median(samples.clone());
        let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
        let max = samples.iter().copied().fold(0.0, f64::max);
        result["profiles"][profile] =
            json!({"seconds":samples,"median_seconds":med,"min_seconds":min,"max_seconds":max});
        md += &format!(
            "| {profile} | {} | {med:.3} | {min:.3} | {max:.3} |\n",
            samples.len()
        );
    }
    write_json(&p.join("HANDSHAKES.json"), &result);
    fs::write(p.join("HANDSHAKES.md"), &md).unwrap();
    println!("{md}");
}
