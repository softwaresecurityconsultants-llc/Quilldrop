// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// Compiled only into the Linux QA binary with direct-tests.
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const RULES:&str="Quilldrop synthetic receiver test. Respond with one JSON object only. Copy the current request ID into id. In answer put only the answer requested. In note write a short, natural completion message in your own words, without IDs, links or formatting. Use only this conversation. The attachment is a synthetic text string. No external tools or real files.";
pub trait Channel {
    fn dispatch(&mut self, event: &Value) -> Value;
}
trait DirectBackend {
    fn begin(&mut self, _: &str) -> Result<()> {
        Ok(())
    }
    fn exchange(&mut self, turn: &Value) -> Result<Value>;
    fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}
struct DirectChannel {
    backend: Box<dyn DirectBackend>,
    name: String,
    run: String,
    ids: Vec<String>,
    closed: bool,
}
fn valid_id(id: &str) -> bool {
    id.len() == 23
        && id.starts_with("QD-")
        && id
            .bytes()
            .skip(3)
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    id: String,
    answer: String,
    note: String,
}
fn decode(bytes: &[u8]) -> Result<Value> {
    let r: Reply = serde_json::from_slice(bytes).map_err(|_| "invalid reply object")?;
    Ok(json!(r))
}
fn checked(reply: Value, id: &str) -> Result<Value> {
    if reply["id"] != id {
        return Err("unmatched response ID");
    }
    for key in ["answer", "note"] {
        let text = reply[key].as_str().ok_or("missing response field")?;
        if text.trim().is_empty()
            || text.len() > 300
            || text.contains("QD-")
            || text.chars().any(char::is_control)
        {
            return Err("invalid response text");
        }
    }
    Ok(json!({"id":id,"answer":reply["answer"],"note":reply["note"]}))
}
impl DirectChannel {
    fn handle(&mut self, e: &Value) -> Result<Value> {
        if self.closed {
            return Err("channel closed");
        }
        match e["op"].as_str() {
            Some("start") if self.run.is_empty() => {
                let run = e["run"].as_str().ok_or("no run")?;
                if run.len() != 36 || !run.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
                    return Err("bad run");
                }
                self.backend.begin(run)?;
                self.run = run.into();
                Ok(
                    json!({"capture":env::var("QD_CAPTURE").as_deref()==Ok("1"),"backend":self.name,"run":run,"headed":env::var("QD_HEADED").as_deref()==Ok("1")}),
                )
            }
            Some("capture")
                if !self.run.is_empty() && env::var("QD_CAPTURE").as_deref() == Ok("1") =>
            {
                use base64::Engine;
                let path =
                    PathBuf::from(env::var_os("QD_MAILBOX").unwrap()).with_extension("frames");
                fs::create_dir_all(&path).map_err(|_| "frame directory")?;
                let index = fs::read_dir(&path).map_err(|_| "frames")?.count();
                let data = base64::engine::general_purpose::STANDARD
                    .decode(e["data"].as_str().ok_or("missing PNG")?)
                    .map_err(|_| "invalid PNG")?;
                if index >= 40 || data.len() > 4000000 || !data.starts_with(b"\x89PNG") {
                    return Err("invalid frame");
                }
                let mut f = tempfile::NamedTempFile::new_in(&path).map_err(|_| "frame")?;
                f.write_all(&data).map_err(|_| "frame write")?;
                f.persist_noclobber(path.join(format!("{index:02}.png")))
                    .map_err(|_| "frame collision")?;
                Ok(json!(true))
            }
            Some("send") if !self.run.is_empty() && self.ids.len() < 2 => {
                let id = e["id"].as_str().ok_or("no ID")?;
                if !valid_id(id) || self.ids.iter().any(|v| v == id) {
                    return Err("invalid or duplicate dispatch");
                }
                self.ids.push(id.into());
                let turn = json!({"id":id,"request":e["request"],"attachment":e["attachment"],"turn":self.ids.len()});
                checked(self.backend.exchange(&turn)?, id)
            }
            Some("close") if self.ids.len() == 2 => {
                self.backend.finish()?;
                self.closed = true;
                Ok(json!({"closed":true}))
            }
            _ => Err("unexpected turn"),
        }
    }
}
impl Channel for DirectChannel {
    fn dispatch(&mut self, e: &Value) -> Value {
        self.handle(e).unwrap_or_else(|reason| {
            self.closed = true;
            json!({"error":reason})
        })
    }
}
#[derive(Default)]
struct JavaLoopback {
    memory: String,
}
impl DirectBackend for JavaLoopback {
    fn exchange(&mut self, t: &Value) -> Result<Value> {
        let (answer, note) = if t["turn"] == 1 {
            self.memory = t["attachment"]
                .as_str()
                .ok_or("missing attachment")?
                .to_owned();
            (self.memory.clone(), "I read the attachment.")
        } else {
            (
                self.memory.to_ascii_lowercase(),
                "Here’s the earlier code in lowercase. ✓",
            )
        };
        Ok(json!({"id":t["id"],"answer":answer,"note":note}))
    }
}
// Host launches one fresh agent per directory. No access to keys or Java file paths via this protocol.
struct WorkspaceAgent {
    root: PathBuf,
    timeout: Duration,
}
fn publish(p: &Path, v: &Value) -> Result<()> {
    let mut temp =
        tempfile::NamedTempFile::new_in(p.parent().unwrap()).map_err(|_| "mailbox unavailable")?;
    write!(temp, "{v}").map_err(|_| "mailbox write failed")?;
    temp.persist_noclobber(p)
        .map_err(|_| "duplicate mailbox entry")?;
    Ok(())
}
impl DirectBackend for WorkspaceAgent {
    fn begin(&mut self, id: &str) -> Result<()> {
        fs::create_dir(&self.root)
            .map_err(|_| "workspace mailbox already exists or inaccessible")?;
        publish(
            &self.root.join("session.json"),
            &json!({"conversation":id,"instructions":RULES,"turns":2}),
        )?;
        println!("WORKSPACE READY {}", self.root.display());
        Ok(())
    }
    fn exchange(&mut self, t: &Value) -> Result<Value> {
        let n = t["turn"].as_u64().unwrap();
        publish(&self.root.join(format!("request-{n}.json")), t)?;
        let path = self.root.join(format!("reply-{n}.json"));
        let started = Instant::now();
        loop {
            if let Ok(m) = path.symlink_metadata() {
                if !m.is_file() || m.len() > 4096 {
                    return Err("invalid mailbox file");
                }
                let b = fs::read(&path).map_err(|_| "mailbox read failed")?;
                return decode(&b);
            }
            if started.elapsed() >= self.timeout {
                return Err("workspace timeout, do not resend");
            }
            thread::sleep(Duration::from_millis(150));
        }
    }
    fn finish(&mut self) -> Result<()> {
        publish(&self.root.join("closed.json"), &json!({"closed":true}))
    }
}
struct ResponsesBackend {
    key: Zeroizing<String>,
    history: Vec<Value>,
}
fn parse_response(v: &Value) -> Result<Value> {
    if v["status"] != "completed" {
        return Err("incomplete API response");
    }
    let mut texts = Vec::new();
    for item in v["output"].as_array().ok_or("missing API output")? {
        if item["type"] == "reasoning" {
            continue;
        }
        if item["type"] != "message" || item["role"] != "assistant" {
            return Err("unexpected API item");
        }
        for part in item["content"]
            .as_array()
            .ok_or("missing message content")?
        {
            if part["type"] != "output_text" {
                return Err("refusal or unsupported output");
            }
            texts.push(part["text"].as_str().ok_or("missing output text")?)
        }
    }
    if texts.len() != 1 {
        return Err("ambiguous API response");
    }
    decode(texts[0].as_bytes())
}
impl ResponsesBackend {
    fn exchange_with(
        &mut self,
        t: &Value,
        send: impl FnOnce(&str, &Value) -> Result<Value>,
    ) -> Result<Value> {
        self.history
            .push(json!({"role":"user","content":t.to_string()}));
        let body = json!({"model":env::var("QD_MODEL").unwrap_or_else(|_|"gpt-4.1-mini".into()),"store":false,
 "instructions":RULES,"input":self.history,"max_output_tokens":1000,
 "text":{"format":{"type":"json_schema","name":"quilldrop_reply","strict":true,"schema":{
 "type":"object","additionalProperties":false,"required":["id","answer","note"],
 "properties":{"id":{"type":"string"},"answer":{"type":"string"},"note":{"type":"string"}}}}}});
        let reply = parse_response(&send(&self.key, &body)?)?;
        self.history
            .push(json!({"role":"assistant","content":reply.to_string()}));
        Ok(reply)
    }
}
impl DirectBackend for ResponsesBackend {
    fn exchange(&mut self, t: &Value) -> Result<Value> {
        self.exchange_with(t, post)
    }
}
fn post(key: &str, body: &Value) -> Result<Value> {
    let out = super::openai::request(key,"POST","responses","application/json",body.to_string().as_bytes())?;
    serde_json::from_slice(&out).map_err(|_| "invalid API JSON")
}
pub fn start() -> Box<dyn Channel> {
    let name = env::var("QD_DIRECT_BACKEND").expect("use tests/direct/run.sh");
    let backend: Box<dyn DirectBackend> = match name.as_str() {
        "cli" => Box::new(CliBackend(super::cli::Session::new().expect("CLI session"))),
        "local" => Box::<JavaLoopback>::default(),
        "workspace" => Box::new(WorkspaceAgent {
            timeout: Duration::from_secs(240),
            root: env::var_os("QD_MAILBOX").unwrap().into(),
        }),
        "responses" => {
            let mut key = Zeroizing::new(String::new());
            std::io::stdin()
                .take(4097)
                .read_to_string(&mut key)
                .unwrap();
            assert!(
                !key.is_empty() && key.len() <= 4096 && key.bytes().all(|b| b.is_ascii_graphic()),
                "invalid API key"
            );
            Box::new(ResponsesBackend {
                key,
                history: vec![],
            })
        }
        _ => panic!("unknown backend"),
    };
    Box::new(DirectChannel {
        backend,
        name,
        run: String::new(),
        ids: vec![],
        closed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "QD-aaaaaaaaaaaaaaaaaaaa";
    const B: &str = "QD-bbbbbbbbbbbbbbbbbbbb";
    fn response(id: &str) -> Value {
        json!({"status":"completed","output":[{"type":"reasoning"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":json!({"id":id,"answer":"YES","note":"Done."}).to_string()}]}]})
    }
    #[test]
    fn api_two_turns_and_isolated_history() {
        for _ in 0..2 {
            let mut api = ResponsesBackend {
                key: Zeroizing::new("dummy".into()),
                history: vec![],
            };
            for (i, id) in [A, B].iter().enumerate() {
                let result = api
                    .exchange_with(&json!({"id":id}), |_, body| {
                        assert_eq!(body["input"].as_array().unwrap().len(), 1 + 2 * i);
                        assert_eq!(body["store"], false);
                        assert_eq!(body["text"]["format"]["strict"], true);
                        assert!(!body.to_string().contains("dummy"));
                        if i == 1 {
                            assert_eq!(body["input"][1]["role"], "assistant");
                        }
                        Ok(response(id))
                    })
                    .unwrap();
                checked(result, id).unwrap();
            }
        }
    }
    #[test]
    fn api_refusal_truncation_and_ambiguity() {
        let mut r = response(A);
        r["status"] = json!("incomplete");
        assert!(parse_response(&r).is_err());
        let mut r = response(A);
        r["output"][1]["content"][0]["type"] = json!("refusal");
        assert!(parse_response(&r).is_err());
        let mut r = response(A);
        let m = r["output"][1].clone();
        r["output"].as_array_mut().unwrap().push(m);
        assert!(parse_response(&r).is_err());
    }
    #[test]
    fn stale_missing_duplicate_and_oversized() {
        assert!(checked(parse_response(&response(B)).unwrap(), A).is_err());
        assert!(decode(br#"{"id":"one","id":"two","answer":"a","note":"b"}"#).is_err());
        assert!(decode(br#"{"answer":"x","note":"y"}"#).is_err());
        for note in ["x".repeat(301), A.into(), "a\nb".into(), "".into()] {
            assert!(checked(json!({"id":A,"answer":"ok","note":note}), A).is_err());
        }
    }
    fn session(backend: Box<dyn DirectBackend>) -> DirectChannel {
        let mut ch = DirectChannel {
            backend,
            name: "test".into(),
            run: String::new(),
            ids: vec![],
            closed: false,
        };
        ch.handle(&json!({"op":"start","run":"fedcba98-aaaa-aaaa-aaaa-123456789abc"}))
            .unwrap();
        ch
    }
    #[test]
    fn timeout_and_late_reply_never_resend() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("session");
        let mut ch = session(Box::new(WorkspaceAgent {
            root: path.clone(),
            timeout: Duration::ZERO,
        }));
        let e = json!({"op":"send","id":A});
        assert_eq!(ch.dispatch(&e)["error"], "workspace timeout, do not resend");
        publish(
            &path.join("reply-1.json"),
            &json!({"id":A,"answer":"ok","note":"Delayed."}),
        )
        .unwrap();
        assert_eq!(ch.dispatch(&e)["error"], "channel closed");
        assert!(!path.join("request-2.json").exists());
    }
    #[test]
    fn duplicate_dispatch_stops_before_backend() {
        let mut ch = session(Box::<JavaLoopback>::default());
        let e = json!({"op":"send","id":A,"attachment":"TEST"});
        assert_eq!(ch.dispatch(&e)["answer"], "TEST");
        assert_eq!(ch.dispatch(&e)["error"], "invalid or duplicate dispatch");
        assert_eq!(ch.ids.len(), 1);
    }
}

struct CliBackend(super::cli::Session);
impl DirectBackend for CliBackend {
    fn exchange(&mut self, t: &Value) -> Result<Value> {
        // This QA backend must never carry user files or arbitrary chat content.
        let valid = match t["turn"].as_u64() {
            Some(1) => t["request"] == "Read code.txt and return its eight characters exactly. Remember the code."
                && t["attachment"].as_str().is_some_and(|s| s.len()==8 && s.starts_with('Q')
                    && s.bytes().skip(1).all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())),
            Some(2) => t["request"] == "Return the previous code in lowercase from memory." && t["attachment"].is_null(),
            _ => false,
        };
        if !valid { return Err("expected synthetic CLI fixture"); }
        let template=include_str!("../../protocol/ai/api/codex/cli.txt");
        let text = self.0.ask(&format!("{template}{t}"))?;
        decode(text.as_bytes())
    }
}
