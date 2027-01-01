#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Exercise the real installer and real OpenSSL, stubbing macOS and Cargo only.
set -euo pipefail
cd "$(dirname "$0")/.."
# Old macOS Bash may parse multibyte punctuation following an unbraced name as part of it.
if LC_ALL=C grep -n '[^ -~]' Install.command; then
  echo "Keep installer text ASCII for macOS Bash compatibility." >&2
  exit 1
fi
testdir="$(mktemp -d)"
trap 'rm -rf -- "$testdir"' EXIT
export HOME="$testdir/home" PATH="$testdir/bin:$PATH"
mkdir -p "$HOME" "$testdir/bin" "$testdir/app"
cp Install.command Cargo.toml Cargo.lock rust-toolchain.toml "$testdir/app/"
mkdir -p "$testdir/app/packaging/macos" "$testdir/app/protocol/prompts" "$testdir/app/crates/preflight/certs"
cp packaging/macos/Info.plist "$testdir/app/packaging/macos/"
cp protocol/prompts/*.txt "$testdir/app/protocol/prompts/"
for crate in desktop preflight publisher; do
 mkdir -p "$testdir/app/crates/$crate/src"
 cp "crates/$crate/Cargo.toml" "$testdir/app/crates/$crate/"
 cp "crates/$crate/src/main.rs" "$testdir/app/crates/$crate/src/"
done
cp crates/preflight/src/platform.rs crates/preflight/src/chat_trust.rs "$testdir/app/crates/preflight/src/"
cp crates/preflight/policy.json "$testdir/app/crates/preflight/"
cp crates/preflight/certs/roots.pem "$testdir/app/crates/preflight/certs/"
cp -R crates/desktop/src crates/desktop/icons crates/desktop/web "$testdir/app/crates/desktop/"
mkdir -p "$testdir/app/scripts" "$testdir/app/protocol/receivers/01-java21"
cp protocol/receivers/01-java21/Receiver.jar "$testdir/app/protocol/receivers/01-java21/"
cd "$testdir/app"
echo '[[ "$1" == --assets ]]' > scripts/build.sh
cat > scripts/rustup-bootstrap.sh <<'STUB'
echo fetch >> "$HOME/fetches"
mkdir -p "$CARGO_HOME/bin"
ln -s "$MOCK_BIN/mock" "$CARGO_HOME/bin/rustup"
STUB
touch crates/desktop/{build.rs,tauri.conf.json} "$HOME/login.keychain-db"
export RUSTUP_HOME="$HOME/user-rustup" RUSTC=/broken/compiler RUSTC_WRAPPER=/bad/wrapper
export MOCK_BIN="$testdir/bin" MOCK_ARCH=x86_64
export MOCK_HOST=x86_64-apple-darwin
cat > "$testdir/bin/mock" <<'MOCK'
#!/bin/bash
set -eu
case "${0##*/}" in
uname) if [[ "$1" = -s ]]; then echo Darwin; else echo "$MOCK_ARCH"; fi;;
security)
 case "$1" in
 default-keychain) echo "    \"$HOME/login.keychain-db\"";;
 find-identity)
  echo "  1) 1111111111111111111111111111111111111111 \"Other expired\" (CSSMERR_TP_CERT_EXPIRED)"
  if [[ -f "$HOME/identity" ]]; then
   hash="$(cat "$HOME/identity")"
   echo "  2) $hash \"Quilldrop Local\""
   echo "  1) $hash \"Quilldrop Local\""
  fi;;
 import)
  [[ "$3" = -k && "$4" = "$HOME/login.keychain-db" && "$6" = pkcs12 && "$9" = -x && "${11}" = /usr/bin/codesign ]] || exit 1
  cert="$(openssl pkcs12 -in "$2" -nokeys -passin fd:3 3<<<"$8")"
  openssl x509 -noout -checkend 86400 <<<"$cert" >/dev/null
  detail="$(openssl x509 -noout -text <<<"$cert")"
  [[ "$detail" == *"Code Signing"* && "$detail" == *"CA:FALSE"* ]] || exit 1
  openssl x509 -noout -sha1 -fingerprint <<<"$cert" | sed 's/^.*=//;s/://g' > "$HOME/identity"
  echo import >> "$HOME/imports";;
 *) exit 8;;
 esac;;
xcrun)
 case "${!#}" in
 --show-sdk-path) echo "$HOME";;
 clang|clang++) echo "$MOCK_BIN/compiler";;
 esac;;
compiler)
 cp /usr/bin/true "${!#}";;
rustup)
 if [[ "$1" = toolchain ]]; then
  [[ "$3" = "1.93.0-$MOCK_HOST" ]] || exit 1
  dest="$RUSTUP_HOME/toolchains/$3"
  if [[ "$2" = uninstall ]]; then mv "$dest" "$dest.broken"; exit; fi
  mkdir -p "$dest/bin"
  for cmd in cargo rustc rustdoc; do ln -s "$MOCK_BIN/mock" "$dest/bin/$cmd"; done
  echo install >> "$HOME/installs"
 fi;;
rustc)
 if [[ "$0" == "$MOCK_BIN/rustc" && "${BROKEN:-}" == yes ]]; then echo 'dyld: missing LLVM symbol' >&2; exit 134; fi
 if [[ "$1" = -vV ]]; then
  echo "release: 1.93.0"
  echo "host: $MOCK_HOST"
 else cp /usr/bin/true "${!#}"; fi;;
cargo)
 if [[ "$1" = --version ]]; then
   if [[ "$0" = "$MOCK_BIN/cargo" ]]; then echo "cargo ${SYSTEM_RUST:-1.87.0} (simulated)"; else echo 'cargo 1.93.0 (private)'; fi
   exit 0
 fi
 [[ "$RUSTC" == "${0%/*}/rustc" && -z "${RUSTC_WRAPPER:-}" && "$RUSTDOC" == "${0%/*}/rustdoc" ]] || exit 1
 [[ "$PWD" == "$HOME/.quilldrop/build-tools/source."* ]] || exit 1
 [[ -s protocol/receivers/01-java21/Receiver.jar && -f protocol/prompts/Prompts.txt && -f crates/desktop/src/main.rs && -s crates/desktop/src/browser/browser.js && -s crates/preflight/src/chat_trust.rs && -s crates/preflight/policy.json && -s crates/preflight/certs/roots.pem && -f crates/desktop/web/index.html && -f crates/desktop/icons/icon.png ]] || exit 1
 mkdir -p crates/desktop/gen/schemas
 echo check > crates/desktop/gen/schemas/acl-manifests.json
 echo "$0" >> "$HOME/used"
 echo build >> "$HOME/builds"
 [[ ! -e "$HOME/fail-build" ]] || exit 1
 mkdir -p "$CARGO_TARGET_DIR/release"; touch "$CARGO_TARGET_DIR/release/quilldrop";;
codesign)
 echo "$*" >> "$HOME/codesign-log"
 [[ "$1" != --force || ! -f "$HOME/fail-sign" ]] || exit 1
 [[ "$1" != --verify || ! -f "$HOME/tampered" ]] || exit 1;;
open) echo open >> "$HOME/opens";;
plutil) if [[ "$1" = -extract ]]; then cat "$HOME/id" 2>/dev/null || echo com.softwaresecurityconsultants.quilldrop; fi;;
pgrep) exit 1;;
esac
MOCK
chmod +x "$testdir/bin/mock"
for cmd in security cargo rustc rustdoc compiler curl codesign uname pgrep plutil xcode-select xcrun open; do
 ln -s mock "$testdir/bin/$cmd"
done
expect_stop(){ if bash Install.command; then echo 'Unexpected success' >&2; exit 1; fi; }
pin="$HOME/Library/Application Support/Quilldrop/signing.sha1"
touch "$HOME/fail-build"
expect_stop
[[ ! -e "$HOME/imports" ]] || exit 1
rm "$HOME/fail-build"
touch "$HOME/fail-sign"
expect_stop
[[ -f "$HOME/identity" && ! -e "$pin" ]] || exit 1
rm "$HOME/fail-sign"
bash Install.command
id="$(cat "$pin")"
[[ "$id" = "$(cat "$HOME/identity")" ]] || exit 1
test -f "$HOME/Applications/Quilldrop.app/Contents/MacOS/Quilldrop"
count="$(wc -l < "$HOME/builds")"
bash Install.command
[[ "$(wc -l < "$HOME/builds")" = "$count" ]] || exit 1
touch "$HOME/tampered"; expect_stop; rm "$HOME/tampered"
echo 'revision' >> crates/desktop/src/main.rs
support="$HOME/Library/Application Support"
echo unrelated.app > "$HOME/id"
expect_stop
rm "$HOME/id"
bash Install.command
grep -q 'identifier "com.softwaresecurityconsultants.quilldrop"' "$HOME/codesign-log"
[[ "$(cat "$pin")" == "$id" ]] || exit 1
echo "PASS unrelated app refused and matching signed update installed"
echo 'next revision' >> crates/desktop/src/main.rs
echo 2222222222222222222222222222222222222222 > "$HOME/identity"
expect_stop
[[ "$(cat "$pin")" = "$id" && "$(grep -c import "$HOME/imports")" = 1 ]] || exit 1
[[ -z "$(find "$HOME/Applications" -name '*.p12' -o -name '*.pem')" ]] || exit 1
[[ "$(grep -c fetch "$HOME/fetches")" = 1 && "$(grep -c install "$HOME/installs")" = 1 ]] || exit 1
[[ -z "$(find "$HOME/Applications" -name '.quilldrop-build.*')" ]] || exit 1
grep -Fq "$HOME/.quilldrop/build-tools/rustup/toolchains/1.93.0-x86_64-apple-darwin/bin/cargo" "$HOME/used"
[[ ! -d crates/desktop/gen && -z "$(find "$HOME/.quilldrop/build-tools" -name 'source.*')" ]] || exit 1
echo 'PASS Tauri writes outside the original tree and staging folders are cleaned'
echo 'PASS older Homebrew pair skipped, only one bootstrap and one install across subsequent runs'
export SYSTEM_RUST=1.93.0 MOCK_ARCH=arm64 MOCK_HOST=aarch64-apple-darwin
export HOME="$testdir/healthy user"
mkdir -p "$HOME"; touch "$HOME/fail-build"
expect_stop
[[ ! -e "$HOME/fetches" && "$(cat "$HOME/used")" = "$MOCK_BIN/cargo" ]] || exit 1
export BROKEN=yes
expect_stop
[[ "$(grep -c install "$HOME/installs")" = 1 ]] || exit 1
grep -Fq '1.93.0-aarch64-apple-darwin/bin/cargo' "$HOME/used"
echo 'PASS matching local pair reused, broken compiler rejected, Apple silicon fallback'
echo 'PASS lazy creation, failed signing recovery, repeat launch, update, tamper and replacement checks'
