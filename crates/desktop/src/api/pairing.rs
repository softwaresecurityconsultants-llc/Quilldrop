// Copyright (c) 2026 Software Security Consultants, LLC.
// SPDX-License-Identifier: MIT
// A single synthetic handshake, separate from the user's active chat.
use super::{http, Result};
use serde_json::{json, Value};
fn id<'a>(v: &'a Value, prefix: &str) -> Result<&'a str> {
    v.as_str()
        .filter(|s| {
            s.starts_with(prefix)
                && s.len() > prefix.len()
                && s.len() < 160
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
        .ok_or("metadata")
}
fn file<'a>(list: &'a Value, container: &str, name: &str) -> Result<&'a str> {
    if list["has_more"] != false {
        return Err("metadata");
    }
    let path = format!("/mnt/data/{name}");
    let mut found = list["data"]
        .as_array()
        .ok_or("metadata")?
        .iter()
        .filter(|f| f["path"] == path);
    let f = found.next().ok_or("artifact")?;
    if found.next().is_some() || f["container_id"] != container {
        return Err("metadata");
    }
    id(&f["id"], "cfile_")
}
struct Client<'a>(&'a str);
impl Client<'_> {
    fn json(&self, method: &str, path: &str, body: &[u8]) -> Result<Value> {
        serde_json::from_slice(&http::request(
            self.0,
            method,
            path,
            "application/json",
            body,
        )?)
        .map_err(|_| "metadata")
    }
    fn upload(&self, container: &str, name: &str, bytes: &[u8]) -> Result<String> {
        let b = format!(
            "qd{:032x}",
            u128::from_be_bytes(crate::archive::random().map_err(|_| "random")?)
        );
        let mut data=format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
        data.extend_from_slice(bytes);
        data.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
        let raw = http::request(
            self.0,
            "POST",
            &format!("containers/{container}/files"),
            &format!("multipart/form-data; boundary={b}"),
            &data,
        )?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| "metadata")?;
        let path = v["path"]
            .as_str()
            .and_then(|s| s.strip_prefix("/mnt/data/"))
            .ok_or("metadata")?;
        if v["container_id"] != container
            || !path.ends_with(name)
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("metadata");
        }
        Ok(if path == name {
            String::new()
        } else {
            format!("cp -- {path} {name} && ")
        })
    }
    fn pair(&self, c: &str, model: &str, invite: &str, fp: &str) -> Result<Value> {
        let mut cmd = String::from("cd /mnt/data && ");
        for (name, data) in [
            (
                "Receiver.jar",
                include_bytes!("../../../../protocol/receivers/01-java21/Receiver.jar").as_slice(),
            ),
            ("invitation.json", invite.as_bytes()),
            ("profile.json", br#"{"storageRoot":"/dev/shm"}"#),
        ] {
            cmd.push_str(&self.upload(c, name, data)?);
        }
        cmd.push_str(&format!("java -jar Receiver.jar pair {fp} </dev/null"));
        let body = json!({"model":model,"tool_choice":"required","store":false,"max_output_tokens":1024,"max_tool_calls":1,
 "tools":[{"type":"shell","environment":{"type":"container_reference","container_id":c}}],
 "input":format!("Run exactly this single command once with the shell tool. Wait for completion. Do not read other files or run other commands. Reply only done or failed. {cmd}")});
        let r = self.json("POST", "responses", body.to_string().as_bytes())?;
        let out = r["output"].as_array().ok_or("execution")?;
        let mut calls = out.iter().filter(|x| x["type"] == "shell_call");
        if r["status"] != "completed"
            || calls.next().ok_or("execution")?["action"]["commands"] != json!([cmd])
            || calls.next().is_some()
        {
            return Err("execution");
        }
        let route = format!("containers/{c}/files");
        let list = self.json("GET", &format!("{route}?limit=100"), &[])?;
        let tag = format!("Quilldrop-{}", fp[..16].to_ascii_lowercase());
        let read = |suffix: &str| -> Result<String> {
            let f = file(&list, c, &format!("{tag}-{suffix}"))?;
            let bytes = http::request(
                self.0,
                "GET",
                &format!("{route}/{f}/content"),
                "application/json",
                &[],
            )?;
            if bytes.len() > 65536 {
                return Err("artifact");
            }
            String::from_utf8(bytes).map_err(|_| "artifact")
        };
        Ok(json!({"proof":read("pairing-reply.json")?,"fingerprint":read("fingerprint.txt")?}))
    }
}
pub(super) fn run(key: &str, model: &str, cents: u32, invite: &str, fp: &str) -> Result<Value> {
    if !(10..=10000).contains(&cents) {
        return Err("budget");
    }
    if fp.len() != 64
        || !fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        || invite.len() > 8192
    {
        return Err("invalid");
    }
    let v: Value = serde_json::from_str(invite).map_err(|_| "invalid")?;
    if v["format"] != "qd2" || v["method"] != "01-java21" || !v["identity"].is_null() {
        return Err("invalid");
    }
    let client = Client(key);
    let created=client.json("POST","containers",br#"{"name":"qd-pair","memory_limit":"1g","expires_after":{"anchor":"last_active_at","minutes":20}}"#)?;
    let c = id(&created["id"], "cntr_")?;
    let result = client.pair(c, model, invite, fp);
    let deleted = client
        .json("DELETE", &format!("containers/{c}"), &[])
        .map_err(|_| "cleanup")?;
    if deleted["id"] != c || deleted["deleted"] != true {
        return Err("cleanup");
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn artifact_binding() {
        let row = json!({"path":"/mnt/data/a","container_id":"cntr_a","id":"cfile_x"});
        let list = json!({"has_more":false,"data":[row]});
        assert_eq!(file(&list, "cntr_a", "a"), Ok("cfile_x"));
        assert!(file(&list, "cntr_b", "a").is_err());
        assert!(file(&list, "cntr_a", "b").is_err());
        assert!(file(&json!({"has_more":false,"data":[row,row]}), "cntr_a", "a").is_err());
        assert!(file(&json!({"has_more":true,"data":[row]}), "cntr_a", "a").is_err());
        for s in ["cntr_", "cntr_../a", "cntr_a?", "cntr_a\r", "other"] {
            assert!(id(&json!(s), "cntr_").is_err())
        }
    }
    #[test]
    fn before_billing() {
        for n in [0, 1, 9, 10001, u32::MAX] {
            assert_eq!(run("", "", n, "", ""), Err("budget"))
        }
        for fp in [
            "",
            &"a".repeat(64),
            &"X".repeat(64),
            &"A".repeat(63),
            &"A".repeat(64),
        ] {
            assert_eq!(run("", "", 10, "{}", fp), Err("invalid"))
        }
    }
}
