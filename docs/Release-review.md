# Quilldrop release review

For 0.5.64 include default-browser handoff, URL history and the Downloads folder in the privacy review. See [handoff](Handoff.md).

## Earlier review of 0.5.59

**Decision pending. Keep the preview private until ownership, third-party license scope, export and release testing are settled.** This engineering review is not legal advice.

## Desktop build checks

Verify the [Debian and Ubuntu build commands](Build.md#linux-desktop) from the release archive. Launch with an unlocked Secret Service keyring. On macOS, verify that a repeat installation preserves the signing identity.

## Signing and custody

| Purpose | Storage and recovery |
|---|---|
| Desktop invitation and setup | macOS Security Framework permanent, nonextractable P-256 key tagged com.softwaresecurityconsultants.quilldrop.invitation-signing.v1. Linux uses Secret Service, com.softwaresecurityconsultants.quilldrop.signing.v1. First use creates it. A public pin and file lock protect reuse. A mismatched, missing pinned or locked identity blocks signing. Restore access before retrying. |
| Publisher metadata | Separate com.softwaresecurityconsultants.quilldrop.publisher.v1 key in Keychain or Linux Secret Service. Created only on explicit initialization. The source and publisher home pin only public data. Signatures are checked again before use. Identical revisions reuse unexpired signed bytes. Never delete the public pins to repair a missing identity. No automatic rotation. |
| macOS developer installation | `Install.command` reuses the local signing identity after a successful build. Initial creation briefly stages an encrypted key and password-protected PKCS#12 in a private temporary directory. It imports the identity into Keychain, removes staging on normal cleanup and pins the public fingerprint. The security import password is passed on the command line. Crashes or privileged observers remain a risk. Use Developer ID for distribution. |
| Public Mac distribution | Use a Developer ID Application identity in Keychain and a notarytool Keychain profile. Operator-only commands. Store distribution requires a different signing and sandbox configuration. |
| Sessions and previews | Ephemeral keys stay in the respective processes. Deliberately avoid persistent Keychain copies. The Java receiver clears its reference to the preview signer on closure. Exit does not prove physical erasure. |
| Project encryption | Independent symmetric key per saved text snapshot. Keychain or Secret Service. Deleting a project removes its key first. Old copies, backups and previously exported plaintext are outside this guarantee. |

Run `cargo run --locked -p quilldrop-publish --bin qd-package -- --history` in a Git checkout. For a source package, run `cargo run --locked -p quilldrop-publish --bin qd-package -- --verify=dist/Quilldrop-0.5.68.zip` to require an exact match to the scanned source manifest. The scan covers common private PEM, JWK, token and keystore patterns. It cannot certify absence of every secret, inspect embedded video pixels or revoke prior copies. Review public embeds, recordings, metadata, historical commits, screenshots, test fixtures and generated HTML separately. If a real key ever leaked, rotate and revoke before release. Test keys generated in disposable stores or tests are not production identities.

## License finding

The [MIT license](../LICENSE) covers original Quilldrop software. Retain the notice in copies and substantial portions. Confirm contributor rights and earlier license obligations before publishing. Third-party licenses still apply.

[Dependency inventory](Dependency-review.csv) covers 487 distinct crate versions in the shared workspace lockfile, including tools and target-only entries. Manifest metadata was checked locally or from matching checksum-verified crate downloads. This is broader than the shipped binary and is not a complete notice bundle. Five MPL-2.0 entries are cssparser, cssparser-macros, dtoa-short, option-ext and selectors. For covered files distributed in executable form, provide access to corresponding source including changes, preserve notices and explain where to get it. The two r-efi entries offer permissive alternatives. ring lists Apache-2.0 AND ISC. Check bundled code and notice files individually. Retain certificate bundle provenance and MPL notices, including crates/preflight/licenses/LICENSE-certifi.txt.

Before publishing, inventory the final app, receiver ZIP, tools and media separately. Document required notices, source availability and any attribution. Reserve SSC names and logo under a separate trademark policy. Review permission to distribute Codex screenshots and third-party UI elements. Provide a SECURITY.md with a monitored private reporting channel. Check [licensing and export](Licensing-and-export.md) and [Apple planning](Launch.md).

References • [GNU LGPLv3](https://www.gnu.org/licenses/lgpl-3.0.html) · [MPL FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) · [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
