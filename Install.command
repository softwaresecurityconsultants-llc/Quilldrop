#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Local macOS build. Never change system trust or select an unrelated certificate.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
fail(){ printf '%s\n' "$*" >&2; exit 1; }
[[ "$(uname -s)" == Darwin ]] || fail "This installer is for macOS."
config="$HOME/Library/Application Support/Quilldrop"
dest="$HOME/Applications/Quilldrop.app"
bundle=com.softwaresecurityconsultants.quilldrop
installed="$bundle"
previous="$dest"
mkdir -p "$config" "$HOME/Applications"
pin="$config/signing.sha1"
lock="$config/install.lock"
# Serialize parallel Finder launches. The kernel releases the lock on exit.
if [[ "${1:-}" != --locked ]]; then
  exec /usr/bin/perl -MFcntl=:flock -e '
    open(my $lock, ">>", shift) or die "Cannot open install lock\n";
    flock($lock, LOCK_EX|LOCK_NB) or die "Quilldrop installation already running.\n";
    system("/bin/bash","./Install.command","--locked");
    exit($? == -1 || ($? & 127) ? 1 : $? >> 8);
  ' "$lock"
fi
identity=""
source_pin="$pin"
if [[ -d "$dest" && ! -L "$dest" ]]; then
  installed="$(plutil -extract CFBundleIdentifier raw -o - "$dest/Contents/Info.plist")" || fail "Cannot read installed identifier."
  [[ "$installed" == "$bundle" ]] || fail "Different app identifier. Move the existing app aside before installing Quilldrop."
fi
if [[ -f "$source_pin" ]]; then
  identity="$(cat "$source_pin")"
  [[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]] || fail "Invalid signing pin. Restore $pin before updating."
fi
requirement(){ printf 'identifier "%s" and certificate leaf = H"%s"' "${1:-$bundle}" "$identity"; }
verify_app(){ codesign --verify --strict -R="$(requirement "${2:-$bundle}")" "$1"; }
# Record the actual build inputs inside the signed app. User overrides stay external.
inputs=(Cargo.toml Cargo.lock rust-toolchain.toml crates/{desktop,preflight,publisher}/Cargo.toml
  crates/{preflight,publisher}/src/main.rs crates/preflight/src/chat_trust.rs crates/preflight/src/platform.rs crates/preflight/policy.json crates/preflight/certs/roots.pem
  packaging/macos/Info.plist protocol/prompts/Prompts.txt protocol/prompts/JavaPrompts.txt crates/desktop/build.rs crates/desktop/tauri.conf.json
  crates/desktop/src/*.rs crates/desktop/src/*/*.rs crates/desktop/src/browser/browser.js crates/desktop/src/preview/preview.pem crates/desktop/icons/* crates/desktop/web/index.html)
digest="$({ shasum -a 256 "${inputs[@]}" && uname -m; } | shasum -a 256 | awk '{print $1}')"
if [[ -e "$dest" || -L "$dest" ]]; then
  [[ -d "$dest" && ! -L "$dest" ]] || fail "Unexpected install path."
  if [[ -n "$identity" ]]; then
    verify_app "$dest" "$installed" || fail "Existing app has a different identity or was modified."
    if [[ "$installed" == "$bundle" && -f "$dest/Contents/Resources/build.sha256" && "$(cat "$dest/Contents/Resources/build.sha256")" == "$digest" ]]; then
      echo "Quilldrop is current. Opening..."
      open "$dest"
      exit 0
    fi
  fi
  if pgrep -x Quilldrop >/dev/null; then fail "End your active chat and quit Quilldrop before updating."; fi
fi
if ! xcode-select -p >/dev/null 2>&1 || ! xcrun --find clang >/dev/null 2>&1; then
  xcode-select --install || true
  fail "Finish Apple's Command Line Tools installation, then double-click Install.command again."
fi
work="$(mktemp -d "$HOME/Applications/.quilldrop-build.XXXXXXXX")"
stage=""
cleanup(){
  if [[ -n "${stage:-}" ]]; then rm -rf -- "$stage"; fi
  if [[ -d "$work/previous.app" && ! -e "$dest" ]]; then
    mv "$work/previous.app" "$previous" || { echo "Previous app preserved in $work" >&2; return; }
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Never inherit a toolchain, SDK, target or compiler wrapper from another project.
unset RUSTC RUSTDOC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTFLAGS RUSTDOCFLAGS \
  CARGO_BUILD_TARGET CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_ENCODED_RUSTFLAGS \
  RUSTUP_TOOLCHAIN DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH DYLD_INSERT_LIBRARIES \
  LD_LIBRARY_PATH LIBRARY_PATH CPATH CFLAGS CXXFLAGS LDFLAGS SDKROOT MACOSX_DEPLOYMENT_TARGET
case "$(uname -m)" in
  arm64) host=aarch64-apple-darwin ;;
  x86_64) host=x86_64-apple-darwin ;;
  *) fail "This build requires an Intel or Apple silicon Mac." ;;
esac
version="$(awk -F'"' '/^rust-version = / {print $2; exit}' crates/desktop/Cargo.toml)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Cannot read the pinned Rust version. Extract the full ZIP again."
toolchain="$version-$host"
echo "Checking the Mac SDK and Rust ${toolchain}..."
SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" || fail "No macOS SDK available. Check Apple's Command Line Tools."
CC="$(xcrun --sdk macosx --find clang)"
CXX="$(xcrun --sdk macosx --find clang++)"
export SDKROOT CC CXX
[[ -d "$SDKROOT" && -x "$CC" && -x "$CXX" ]] || fail "The selected macOS SDK or compiler is missing."
printf 'int main(void){return 0;}\n' > "$work/check.c"
"$CC" -isysroot "$SDKROOT" "$work/check.c" -o "$work/check-c" && "$work/check-c" \
  || fail "Apple's compiler could not build and run a test program. Check the Command Line Tools or Xcode license."
printf 'fn main(){assert_eq!(2 + 2, 4);}\n' > "$work/check.rs"
probe_rust(){
  local bin="$1" compiler cargo_version
  [[ -x "$bin/rustc" && -x "$bin/cargo" && -x "$bin/rustdoc" ]] || return 1
  cargo_version="$("$bin/cargo" --version)" || return 1
  [[ "$cargo_version" == "cargo $version "* ]] || return 1
  compiler="$("$bin/rustc" -vV)" || return 1
  grep -Fxq "release: $version" <<<"$compiler" || return 1
  grep -Fxq "host: $host" <<<"$compiler" || return 1
  "$bin/rustc" --edition 2021 -C "linker=$CC" "$work/check.rs" -o "$work/check-rust" || return 1
  "$work/check-rust" || return 1
  selected="$bin"
}
tools="$HOME/.quilldrop/build-tools"
private_bin="$tools/rustup/toolchains/$toolchain/bin"
user_rustup="${RUSTUP_HOME:-$HOME/.rustup}"
existing_cargo="$(command -v cargo || true)"
selected=""
# Prefer the stable private cache. Direct paths avoid rustup proxies selecting a different version.
for candidate in "$private_bin" "$user_rustup/toolchains/$toolchain/bin" "$user_rustup/toolchains/stable-$host/bin" "${existing_cargo%/*}"; do
  [[ -n "$candidate" && -x "$candidate/cargo" ]] || continue
  if [[ -x "$candidate/rustup" && "$candidate/cargo" -ef "$candidate/rustup" ]]; then continue; fi
  if probe_rust "$candidate" >"$work/probe.log" 2>&1; then break; fi
  echo "Skipping incompatible or unusable Rust in $candidate"
done
export CARGO_HOME="$tools/cargo" RUSTUP_HOME="$tools/rustup"
mkdir -p "$CARGO_HOME" "$RUSTUP_HOME"
if [[ -z "$selected" ]]; then
  echo "Installing matched Rust and Cargo in $tools. Homebrew will be left alone."
  manager="$CARGO_HOME/bin/rustup"
  if ! "$manager" --version >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 https://sh.rustup.rs -o "$work/rustup-init.sh" \
      || fail "Could not download the official rustup installer. Check internet access and rerun."
    sh "$work/rustup-init.sh" -y --profile minimal --no-modify-path --default-toolchain none \
      || fail "Private rustup setup failed. See the message above and rerun."
  fi
  # Repair only a failed Quilldrop-managed installation, never a user's toolchain.
  if [[ -d "$RUSTUP_HOME/toolchains/$toolchain" ]]; then
    "$manager" toolchain uninstall "$toolchain"
  fi
  "$manager" toolchain install "$toolchain" --profile minimal --no-self-update \
    || fail "Rust download failed. Check internet access and retry."
  probe_rust "$private_bin" || fail "Rust $toolchain could not compile and run a small program. See the compiler output above."
fi
export PATH="$selected:$PATH" RUSTC="$selected/rustc" RUSTDOC="$selected/rustdoc"
export CARGO_TARGET_DIR="$tools/target/$toolchain"
echo "Checked Rust $version and Cargo $version for $host. Building Quilldrop..."
# Tauri writes gen/schemas in its source tree, even with CARGO_TARGET_DIR set.
# Stage only the inputs covered by the build hash. Leave Downloads read-only.
stage="$(mktemp -d "$tools/source.XXXXXXXX")"
echo "Staging Quilldrop outside Downloads in $stage"
for input in "${inputs[@]}"; do
  mkdir -p "$stage/$(dirname "$input")"
  cp "$input" "$stage/$input"
done
(
  cd "$stage" || exit 1
  "$selected/cargo" test --locked --manifest-path crates/desktop/Cargo.toml || exit 1
  "$selected/cargo" build --release --locked --manifest-path crates/desktop/Cargo.toml || exit 1
) || fail "Desktop tests or build failed. Installation stopped."
app="$work/Quilldrop.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$CARGO_TARGET_DIR/release/quilldrop" "$app/Contents/MacOS/Quilldrop"
cp packaging/macos/Info.plist "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
printf '%s\n' "$digest" > "$app/Contents/Resources/build.sha256"
# Defer all identity discovery and creation until there is an app to sign.
identities="$(security find-identity -p codesigning)" || fail "Cannot read your signing identities. Unlock Keychain and retry."
if [[ -z "$identity" ]]; then
  identity="${QUILLDROP_SIGN_ID:-}"
  if [[ -z "$identity" ]]; then
    identity="$(awk '/"Quilldrop Local"/ && $1 ~ /^[0-9]+\)$/ {print toupper($2)}' <<<"$identities" | sort -u)"
  fi
  if [[ -z "$identity" ]]; then
    [[ ! -e "$dest" ]] || fail "Existing app found without its signing identity. Restore that identity before updating."
    keychain="$(security default-keychain -d user | sed -E 's/^[[:space:]]*"//;s/"[[:space:]]*$//')"
    [[ -n "$keychain" && -f "$keychain" ]] || fail "Unlock the default user keychain and retry."
    echo "Creating Quilldrop Local in your user keychain..."
    secrets="$work/signing"
    mkdir -m 700 "$secrets"
    cat > "$secrets/cert.cnf" <<'CONF'
[req]
prompt = no
distinguished_name = subject
x509_extensions = signing
[subject]
CN = Quilldrop Local
[signing]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = codeSigning
subjectKeyIdentifier = hash
CONF
    # The encrypted staging files live only in this private temporary directory.
    pw="$(openssl rand -hex 32)"
    openssl req -new -x509 -sha256 -newkey rsa:3072 -days 3650 \
      -config "$secrets/cert.cnf" -passout fd:3 3<<<"$pw" \
      -keyout "$secrets/key.pem" -out "$secrets/cert.pem" 2>"$secrets/generation.log" || fail "Could not generate the local certificate."
    identity="$(openssl x509 -in "$secrets/cert.pem" -noout -fingerprint -sha1 | sed 's/^.*=//;s/://g')"
    [[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]] || fail "Could not identify the new certificate."
    openssl pkcs12 -export -name "Quilldrop Local" -inkey "$secrets/key.pem" \
      -in "$secrets/cert.pem" -out "$secrets/identity.p12" -passin fd:3 -passout fd:4 \
      -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 3<<<"$pw" 4<<<"$pw"
    security import "$secrets/identity.p12" -k "$keychain" -f pkcs12 -P "$pw" -x -T /usr/bin/codesign \
      || fail "Keychain import failed. Unlock your default keychain, then retry."
    unset pw
    rm -rf -- "$secrets"
    identities="$(security find-identity -p codesigning)"
  fi
fi
[[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]] || fail "Multiple or invalid Quilldrop identities. Select one with QUILLDROP_SIGN_ID."
identity="$(printf '%s' "$identity" | tr 'a-f' 'A-F')"
awk -v wanted="$identity" 'toupper($2)==wanted && !/CERT_EXPIRED|CERT_REVOKED|CERT_NOT_VALID_YET/ {ok=1} END{exit !ok}' <<<"$identities" \
  || fail "Quilldrop signing identity is unavailable or expired. Restore it in Keychain. No replacement was created."
if [[ -d "$dest" ]]; then verify_app "$dest" "$installed" || fail "Cannot replace an app with a different signature."; fi
echo "Signing Quilldrop..."
codesign --force --sign "$identity" --timestamp=none -r="designated => $(requirement)" "$app" || fail "App signing failed."
verify_app "$app" || fail "App verification failed."
if [[ ! -f "$pin" ]]; then
  printf '%s\n' "$identity" > "$work/signing.sha1"
  mv "$work/signing.sha1" "$pin"
fi
if [[ -d "$previous" ]]; then
  [[ ! -L "$previous" ]] && verify_app "$previous" "$installed" || fail "Previous app changed. Stopping."
  mv "$previous" "$work/previous.app"
fi
mv "$app" "$dest"
echo "Installed $dest"
open "$dest"
