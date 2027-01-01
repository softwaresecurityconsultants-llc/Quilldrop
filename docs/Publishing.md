# Local signing and packaging

The desktop uses bundled settings. There is no update service. Operator tools create separate local files and never publish them. Use a trusted checkout with Rust 1.93.0 and Bash 3.2 or newer.

## Create a recoverable signing identity

On the publisher Mac, decide before the first initialization. To create a new signing key pair with an encrypted backup, run these commands in an interactive terminal.

```bash
bash packaging/macos/sign.sh init 1 --recovery
bash packaging/macos/sign.sh verify
bash packaging/macos/sign.sh public
bash packaging/macos/sign.sh recovery
```

Choose a unique, randomly generated password of at least 16 characters. The password prompt hides input. The tool writes a new owner-only file at **`$HOME/.quilldrop-publisher/publisher-v1.qdkey`**, prints its absolute path, reads the file back, decrypts it and checks that the public and private halves match. Only then does it import the signing key and check signing through the platform provider. It refuses to replace an existing identity or backup. If you interrupted initialization after the key and pin were installed, resume with `bash packaging/macos/sign.sh init 1` and verify the fingerprint.

Save the entire `.qdkey` file as a secure attachment in your password manager, or run `bash packaging/macos/sign.sh recovery --copy` on your Mac and paste the entire encrypted line into a secure note. This requires the recovery password. Keep the password safe, preferably separately. Clipboard history and Universal Clipboard can retain the encrypted copy. Use the attachment option to avoid them. Save the printed SHA-256 fingerprint independently so you can check it on another Mac. `bash packaging/macos/sign.sh public --copy` copies just the public key in Base64 SPKI form. Neither command copies a plaintext private key.


### Restore on a replacement Mac

1. Retrieve the attachment or save just the encrypted line as a plain text file. Use the original source checkout with its public pin when possible.
2. From that checkout run `bash packaging/macos/sign.sh restore "$HOME/Downloads/publisher-v1.qdkey"`, substituting the absolute path to the recovered file. Without a file argument the tool reads the default location. A custom file stays where you put it.
3. Enter your recovery password and compare the displayed fingerprint with the independent record before typing `RESTORE`. A mismatched configured or local pin, an occupied key store and failed authentication block import. If the checkout has no pin, the fingerprint comparison is essential.
4. Run `bash packaging/macos/sign.sh public` to recheck the pin. Restore the public metadata and run `bash packaging/macos/sign.sh verify`. For an interrupted first setup with no signed metadata yet, run `bash packaging/macos/sign.sh init 1` first.

## Sign and verify separate files

Use increasing revisions. Match the browser revision to the reviewed input. Keep the public key pin in `protocol/rules/source.json` under review. An initialized checkout may differ from the unpinned source distribution.

```bash
bash packaging/macos/sign.sh sign 2
bash packaging/macos/sign.sh verify
bash packaging/macos/sign.sh sign 5 protocol/rules/browser.json --browser
bash packaging/macos/sign.sh verify --browser
bash packaging/macos/sign.sh sign 1 --content
bash packaging/macos/sign.sh verify --content
```

Find rules.json, browser.json and content.json under `~/.quilldrop-publisher/public/`. Keep private keys, credentials and recovery backups out of source packages. Distribute the public fingerprint independently. Rebuild to include revised settings. A signed file alone does not change an installed app.

## Package locally

Run `bash scripts/publish.sh package` to create a source ZIP under dist. The rules, browser and content subcommands verify existing signatures locally.

On macOS, configure both Darwin targets, Xcode, QD_DEVELOPER_ID and QD_NOTARY_PROFILE. The dmg subcommand signs a universal image, submits it to Apple for notarization and staples the result. After testing the exact image, the release subcommand validates it and signs a separate release.json locally. Nothing is hosted by these commands.

## Optional GitHub Release

For Linux source builds, see [Linux desktop](Build.md#linux-desktop). On macOS, people building from source can use `bash Install.command`. It signs locally with a Keychain identity and requires no Apple Developer Program membership. A public Mac binary uses a different identity.

For [distribution outside the Mac App Store](https://developer.apple.com/developer-id/), use a Developer ID Application certificate, hardened runtime, timestamp and [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution). Keep private keys and notarization credentials on the signing Mac. Test the stapled DMG after a fresh download on a clean Mac. Check upgrades from a locally signed installation separately because the signing identity changes.

After review, manually attach the DMG, signed release.json, checksum and required notices to a [GitHub Release](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository). Check the downloaded digest against the signed metadata. Release hosting does not enable any in-app update checks.

The README includes an SVG illustration. Tutorial videos are optional and excluded from the source checkout. To enable GitHub’s native player where supported, upload the videos in GitHub and use the resulting attachment links. Review public access before sharing.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
