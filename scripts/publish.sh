#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
. scripts/rust.sh
rust_deps
version=$(awk -F'"' '/^version *=/{print $2; exit}' crates/desktop/Cargo.toml)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
name="Quilldrop-$version"
dmg="$PWD/dist/$name.dmg"
public="$HOME/.quilldrop-publisher/public"
case "${1:-help}" in
 package)
 bash scripts/build.sh --assets
 mkdir -p dist
 cargo run --locked --quiet -p quilldrop-publish --bin qd-package -- "$name"
 ;;
 content)
 bash packaging/macos/sign.sh verify --content

 ;;
 browser)
 bash packaging/macos/sign.sh verify --browser

 ;;
 rules)
 bash packaging/macos/sign.sh verify

 ;;
 dmg)
 [[ "$(uname)" == Darwin ]] || { echo 'DMG creation requires macOS.'; exit 1; }
 : "${QD_DEVELOPER_ID:?Specify Developer ID Application identity}" "${QD_NOTARY_PROFILE:?Specify a notarytool Keychain profile}"
 [[ "$QD_DEVELOPER_ID" == "Developer ID Application: "* ]] || exit 1
 [[ ! -e "$dmg" ]] || { echo 'Existing image left intact. Choose a new version.'; exit 1; }
 bash packaging/macos/sign.sh verify
 bash scripts/build.sh --assets
 mkdir -p dist
 temp=$(mktemp -d "$PWD/dist/build.XXXXXXXX")
 trap 'rm -rf -- "$temp"' EXIT
 app="$temp/image/Quilldrop.app"
 mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
 cp packaging/macos/Info.plist "$app/Contents/"
 export CARGO_TARGET_DIR="$PWD/target"
 cargo test --locked --manifest-path crates/desktop/Cargo.toml
 for arch in aarch64 x86_64; do
  cargo build --locked --release --manifest-path crates/desktop/Cargo.toml --target "$arch-apple-darwin"
 done
 lipo -create "$CARGO_TARGET_DIR"/{aarch64,x86_64}-apple-darwin/release/quilldrop -output "$app/Contents/MacOS/Quilldrop"
 codesign --force --options runtime --timestamp --sign "$QD_DEVELOPER_ID" "$app"
 codesign --verify --strict "$app"
 ln -s /Applications "$temp/image/Applications"
 hdiutil create -volname Quilldrop -srcfolder "$temp/image" -format UDZO "$temp/$name.dmg"
 codesign --timestamp --sign "$QD_DEVELOPER_ID" "$temp/$name.dmg"
 xcrun notarytool submit "$temp/$name.dmg" --keychain-profile "$QD_NOTARY_PROFILE" --wait
 xcrun stapler staple "$temp/$name.dmg"
 xcrun stapler validate "$temp/$name.dmg"
 mv "$temp/$name.dmg" "$dmg"
 ;;
 release)
 [[ "$(uname)" == Darwin ]] || exit 1
 codesign --verify --strict "$dmg"
 xcrun stapler validate "$dmg"
 spctl -a -t open --context context:primary-signature "$dmg"
 cargo run --locked --quiet -p quilldrop-publish -- --metadata release "$version" "$dmg"

 ;;
 *) echo 'Choose package, dmg, rules, content, browser or release. All artifacts remain local.'; exit 2;;
esac
echo "Local artifacts only. See dist and $public."
