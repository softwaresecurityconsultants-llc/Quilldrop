# Third-party notices and redistribution

The inventory below was prepared for 0.5.62. The 0.5.71 lockfile still lists 499 registry packages. A matching count alone does not verify license coverage. Recheck the exact dependencies and notices for each binary before distribution.

The 0.5.71 source checkout excludes compiled Java artifacts. The [build](Build.md) downloads verified dependencies and generates the receiver locally. The packaging discussion below also covers built artifacts.

## Historical distribution review for 0.5.62

## Bottom line

The declared licenses for the 499 third-party Rust crate versions allow redistribution subject to their conditions. None declares a fee for redistribution or a ban on free distribution. A free download can still require attribution, source availability and other notices. This is an engineering inventory, not legal clearance.

**First-party code is available under the [MIT license](../LICENSE).** Keep the copyright and permission notice with copies and substantial portions. Third-party components retain their own terms. Prior grants remain in effect. Before distribution confirm ownership, contributor rights and permissions for screenshots, logos, videos and other assets. Review export obligations separately.

## Artifact boundaries

| Artifact | Findings | Release action |
|---|---|---|
| macOS desktop | The ordinary dependency graph contains 165 third-party versions on each of Intel and ARM. It includes MPL-2.0 option-ext 0.2.0. No GPL-only or LGPL-only Rust dependency appeared. | Keep notices, make the exact MPL-covered source and modifications available, and provide an accessible source location with the download. Inspect the actual signed app and DMG with otool before shipping. No macOS binary was audited here. |
| Linux desktop | The ordinary Rust graph contains 238 third-party versions. The Linux debug executable resolves GTK 3, GLib, WebKitGTK 4.1 and JavaScriptCoreGTK dynamically. These system packages contain LGPL-covered material alongside other licenses. | Use supported system packages. If bundling or modifying them, inventory the exact files, retain licenses, allow replacement where required, and satisfy applicable source and relinking requirements. The source ZIP contains no such shared libraries. |
| Java setup | The Java receiver manifest includes Receiver.java, profile.json and Protocol.txt. The app adds the invitation and README. The first-party Receiver.java is included; no JDK, Node runtime or third-party runtime JAR is embedded. | Check first-party terms for the generated bundle. Review the vendor terms separately if a JDK is ever included. |
| Certificate data | Public trust data derived from Mozilla via certifi is distributed with the project, including the preview subset. | Retain the certifi notice and source provenance. Confirm the precise upstream version and provide the relevant source and modifications. |
| Build and test tools | cssparser 0.38.0, cssparser-macros 0.7.1, dtoa-short 0.3.5 and selectors 0.41.0 appear with build and procedural macro dependencies. All four are MPL-2.0. | Recheck their relevance for any redistributed tool binaries, generated code and source. Use the version-specific source links in the inventory for all five MPL crates. |
| Optional GitHub lab | Browser Web Crypto verifies the lab signatures. No npm package is included. web/engine/jose.js remains part of the browser engine. | Preserve the existing third-party notices. |
| Other notices | ring declares Apache-2.0 AND ISC. Unicode-3.0 terms appear on ICU data and other packages. Multiple permissive licenses still require notices. | Keep required texts and attribution. Review embedded native code and generated data. |

Both r-efi 5.3.0 and 7.2.0 are optional UEFI firmware dependencies of getrandom. Their license expressions allow MIT or Apache-2.0 or LGPL-2.1-or-later. Neither appears in the target-specific Mac or Linux workspace graphs. Neither implements browser messaging.

## Reproduction

Run from the source root with Cargo 1.93.0.

```bash
cargo metadata --locked --format-version 1
for target in aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu; do
  cargo tree --locked -p quilldrop --target "$target" -e normal,no-proc-macro
  cargo tree --locked -p quilldrop --target "$target" -e normal,build
  cargo tree --locked --workspace --target "$target" -i r-efi@5.3.0
  cargo tree --locked --workspace --target "$target" -i r-efi@7.2.0
done
```

The full lockfile includes target-specific entries. Counts describe resolved dependency graphs and do not prove that every library's code is present in the linked executable. The [inventory](Crate-inventory.csv) and [collected notices](Crate-notices.txt) cover the third-party versions in the 0.5.62 lockfile. The test runner opts into two existing locked dependencies, rustls and tempfile. The inventory maps each crate to its version, license expression, archive SHA-256, source URL, target graphs and collected notice filenames. 39 archives had no matching top-level notice filename. Their metadata still declares a license. Verify those projects' attribution and any nested notices before release.

See the [MPL FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/), [LGPL terms](https://www.gnu.org/licenses/lgpl-3.0.html), [native notices](Native-Notices.txt), [release review](Release-review.md) and [export review](Licensing-and-export.md).

## System components and installers

Linux desktop systems vary. GTK, GLib, WebKitGTK and Secret Service may require additional system packages. Installing a distro package via apt is a separate operation from embedding its files in the source ZIP. Review distribution terms again for a bundled runtime, AppImage or offline installer. On macOS the desktop uses the system windowing and webview frameworks. The source archive does not include Apple's frameworks. Review the actual signed bundle, any nested helper binaries, and installer payload separately.

The local Mac build uses a user Keychain identity. Public distribution needs a release process with Developer ID signing, hardened runtime, notarization and stapling. An install4j license does not supply Apple or Windows credentials. For a future Windows port, timestamp signatures on the native executable and installer. Signing alone cannot guarantee that Gatekeeper, SmartScreen, UAC or privacy prompts will never appear.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
