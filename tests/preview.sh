#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Build only the native verifier. The test replaces TLS transport, never the checks.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/dist/preview-target}"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src"
cp crates/preflight/src/platform.rs crates/desktop/src/transfer/archive.rs crates/desktop/src/preview/preview.pem "$tmp/src"
cp crates/desktop/src/preview/mod.rs "$tmp/src/preview.rs"
cat > "$tmp/Cargo.toml" <<'EOF'
[package]
name="preview_tests"
version="0.1.0"
edition="2021"
[dependencies]
rustls-platform-verifier="0.7.1"
ring="0.17.14"
base64="0.22"
serde_json="1"
rustls={version="0.23",default-features=false,features=["std","ring","tls12"]}
libc="0.2"
EOF
cat > "$tmp/src/main.rs" <<'EOF'
mod archive;
#[allow(dead_code)] mod platform;
mod preview;
fn main(){preview::check_sample()}
EOF
# Only the temporary copy uses a simulated transport. Keep the production parser and URL builder.
sed 's/^    tls(host)?;$/    if host.starts_with("dead") {return Err("tls");}/' "$tmp/src/preview.rs" > "$tmp/src/simulated"
mv "$tmp/src/simulated" "$tmp/src/preview.rs"
cat >> "$tmp/src/preview.rs" <<'EOF'

#[test]
fn preview_browser_dispatch(){
 let host=format!("{}--3000--preview.chatgpt.site","b".repeat(32));
 let id="12345678-1234-1234-1234-123456789abc";
 let pin="a".repeat(64);
 let folder=std::env::temp_dir();
 let config=format!("QD_CONNECT {host} {pin} https://chatgpt.com/local/{id}");
 for bad in ["evil.test","user@","../","?x","#","/more","\\other",":443"]{
    assert_eq!(run(&config.replace(&host,&format!("{host}{bad}")),&folder,|_|panic!()),Err("settings"));
 }
 assert_eq!(run(&config.replacen("bbbb","dead",1),&folder,|_|panic!()),Err("tls"));
 assert_eq!(monitored(&config,&folder,|_|true,||false),Err("closed"));
 let mut challenges=std::collections::HashSet::new();
 for _ in 0..2 {
    assert_eq!(run(&config,&folder,|url|{
       let nonce=url.strip_prefix(&format!("https://{host}/download/")).unwrap();
       assert!(valid(nonce,64));
       assert!(challenges.insert(nonce.to_owned()),"retry reused a challenge");
       false
    }),Err("browser"));
 }
 let nonce="c".repeat(64);
 let sig="A".repeat(86);
 assert_eq!(run(&format!("ACK {host} {nonce} {sig} {pin} {id}"),&folder,|url|{
    assert_eq!(url,format!("https://{host}/accept/{nonce}/{sig}"));
    false
 }),Err("browser"));
}
pub fn check_sample(){
 assert_eq!(roots().unwrap().len(),8);
 let args:Vec<_>=std::env::args().collect();
 let data=std::fs::read(&args[1]).unwrap();
 let (host,pin,id,nonce)=(&args[2],&args[3],&args[4],&args[5]);
 let a=args.get(6).map(String::as_str);
 let start=now().unwrap()-4000;
 let check=|v:&[u8],h:&str,p:&str,i:&str,n:&str,t:u64,ack:Option<&str>| verify(v,h,p,i,n,t,ack);
 let response=check(&data,host,pin,id,nonce,start,a).unwrap();
 if a.is_some(){assert_eq!(response["receipt"],true)}else{assert_eq!(response["ready"],"QD_READY_1")}
 assert_eq!(check(&data,host,"wrong",id,nonce,start,a).unwrap_err(),"pin");
 assert_eq!(check(&data,host,pin,"other",nonce,start,a).unwrap_err(),"binding");
 assert_eq!(check(&data,"other",pin,id,nonce,start,a).unwrap_err(),"binding");
 assert_eq!(check(&data,host,pin,id,"other",start,a).unwrap_err(),"binding");
 assert_eq!(check(&data,host,pin,id,nonce,start-60000,a).unwrap_err(),"time");
 assert!(check(&data,host,pin,id,nonce,start,Some("invalid")).is_err());
 let mut bad:Value=serde_json::from_slice(&data).unwrap();
 bad["body"]=json!("{}");
 assert_eq!(check(&serde_json::to_vec(&bad).unwrap(),host,pin,id,nonce,start,a).unwrap_err(),"signature");
}
EOF
cargo build --offline --manifest-path "$tmp/Cargo.toml"
cargo test --offline --manifest-path "$tmp/Cargo.toml"
export QD_NATIVE_VERIFIER="${CARGO_TARGET_DIR:-$tmp/target}/debug/preview_tests"
"$QD_TEST" integration
