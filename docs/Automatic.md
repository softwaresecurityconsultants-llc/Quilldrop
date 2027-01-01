# Automatic transfers (experimental)

**Manual** is the default. Use the existing introduction, drag rows, Connect panel and Downloads inbox there. **Automatic** shares the invitation, verifier, composer and inbox. No Chrome process starts just because you switch tabs.

Switching to Manual stops automatic actions. When you return to Automatic, choose **Start** or **Reconnect Chrome** for a saved project. **Previous** is only available in Chat and Review. If you already sent setup files, check the original chat before starting again.

## First connection

1. Choose **Automatic (experimental) → Chrome → Start**. Quilldrop looks for Google Chrome or Chromium in standard Linux and macOS locations. An ordinary Chrome window can stay open. Quilldrop uses its own persistent profile in the app data folder under `Automatic Chrome`. It never imports a profile or reads browser cookies. Anyone with access to this profile may be able to use its signed-in session. Sign out in Chrome when appropriate.
2. On first use Quilldrop opens ordinary Chrome with debugging off. Sign in to ChatGPT. When your account appears, **quit this Chrome instance** with **Chrome → Quit Google Chrome** on macOS or Exit on Linux. Quilldrop waits for the profile lock to clear, then reopens the same profile over a private CDP pipe. **Keep the second window open for transfers.** On later launches the app reuses this profile, even after restarting Quilldrop. If the session expires, pause, quit the dedicated Chrome instance and choose **Reinitialize**. Never bypass a certificate warning or site check.
3. Select the Cloud workspace in Chrome. Choose **New chat**, an existing conversation visible in the managed browser, or enter the address or bare UUID of a compatible existing chat. A bare UUID gets the `https://chatgpt.com/local/` prefix. Full addresses must use `https://chatgpt.com/local/` or `https://chatgpt.com/c/` and a lowercase UUID. Keep the composer empty. Choose **Next** to review the destination or **Previous** to change it. A fresh Cloud workspace is safest when a previous session used the same folders.

   The wizard shows the version reported by the connected Chrome instance. The rules revision is separate. During pairing, check the displayed address. The tab title, when available, is a local label and does not establish identity.

   [Watch the approval walkthrough](video/approval.mp4). The handshake requests grouped read-only checks where practical. Commands can vary. If Codex asks for permission, expand the command and choose **Allow once** only if it matches the expected setup step. If you are unsure, stop and review it.

4. **Start secure pairing** sends a prerequisite question. Quilldrop waits for the matching user turn, then an exact `QD_READY_1`. A `QD_BLOCKED_1` reply explains the missing capability. The prerequisite report is advisory. The next turn sends the setup ZIP and a separate Verify text file. A short message identifies README.txt and carries the hash of the verification instructions. Automatic detects the conversation URL and a single valid `QD_CONNECT` line. It uses the existing native verifier to construct proof and confirmation URLs and opens them in the same profile. Review warnings before proceeding. Red blocks messaging.
   Switch to Chrome and look for the new preview tab. Keep the original Codex chat open. Sign in only if prompted, with the same OpenAI account and workspace. If the download times out, choose **Retry verification** to request a fresh proof without resending setup files.

5. Choose **Finish** to collapse the wizard. After connection, Enter sends the encrypted parts and corresponding prompt. Shift+Enter inserts a newline. The browser receives the transfer prompt and the published files. The receiving AI still sees decrypted content. A Send click does not prove delivery. Only a verified reply marks the request answered. End Session → Careful submits the signed end request and waits for the signed cleanup receipt.
6. **Pause** or **Manual** stops scheduling browser actions. An action already issued can finish. The proof and confirmation sequence finishes as one operation. Inspect Chrome for a staged draft or pending send before retrying. Automatic never blindly resubmits a send. To send a previously prepared row, switch to Manual and drag it. An active session can reconnect to its bound conversation. Closing the app does not save live session keys.

## Progress, retries and diagnostics

Watch the Automatic walkthrough (optional media) from any setup step. Keep the second Chrome window open. Quilldrop fills the composer and clicks Send. Never edit or manually submit a draft during a check.

The progress bar indicates ongoing work. Elapsed time and the limit apply to the current check. Quilldrop polls about once a second. It waits up to 15 minutes for discovery, 45 seconds for the prerequisite Send button, three minutes for attachments and ten minutes for a setup answer. It stops sooner if the chat reference cannot be matched or an unexpected prerequisite answer persists. It will not click an ambiguous Send control or repeat an uncertain submission.

Choose **Why did this happen?** for an explanation and a suggested fix. **Start** reopens discovery with the same destination selected. Review the destination and choose **Start secure pairing** to send a fresh check. A blocked reply cannot authorize setup.

**Diagnostics** shows UTC timestamps, elapsed milliseconds since Start, individual call durations, grouped polls, matched control counts, stable IDs and visible answers linked to Quilldrop requests. The category filter shows summed call times for the retained events. These exclude time between polls. Up to 500 events are held in memory, with each answer limited to 8,192 characters. Truncated answers are marked. Free text is displayed as plain text and never authorizes a transfer. Diagnostics can include private setup replies and connection details. Review before sharing and use **Clear log** to discard entries. Streaming excerpts are limited to 350 characters. User drafts, file contents and unrelated chat history are excluded. A matched answer can still include sensitive text. A personal follow-up suspends free-text capture for that reference.

## Test Chrome before pairing

In Automatic, open **Chrome → Sign-in test → Test Chrome sign-in**. Manual → Advanced has the same shortcut. The ▶ button plays a 30-second walkthrough (optional media). If you already used the Mac helper, first select **Use Quilldrop Chrome Test** in Automatic to reuse `~/Library/Application Support/Quilldrop Chrome Test`. Quilldrop remembers your choice when it prepares the browser. Quit that helper browser before switching profiles.

1. Sign in normally, then quit the dedicated Chrome instance. If it stays on step one after quitting, select **Check again**. Quilldrop never deletes a lock or copies cookies.
2. Wait for the reopened page. Quilldrop checks for visible sign-in prompts, a profile control or chat history, a Codex route or workspace marker and one editable composer. Expand the sidebar and choose a workspace if needed. These are interface signals. Only the separate prerequisite handshake tests shell and file availability.
3. **For this test only**, quit the second Chrome instance when prompted. Wait for the result in Automatic. The test sends no messages or files. Each step can wait up to 15 minutes. Cancel stops further steps. Quit any remaining dedicated window before repeating the test.

The original Mac helper blocked on the browser process before reading terminal input. The updated helper runs Chrome in the background and waits up to 20 seconds for the profile after your confirmation. The standalone helpers use a local debugging port, so quit the test browser when done.

## What Automatic verifies

Chrome handles the first login. Once CDP connects, Quilldrop checks the security state and certificate evidence for the active chatgpt.com tab before interacting. Insecure states, missing evidence and system verification failures block automation. A separate restricted verification failure warns by default and blocks in strict mode. See [Certificate trust](Certificate-trust.md).

These checks cover the active ChatGPT document at the times Quilldrop interacts with it. They do not attest every resource, the Google login window or every request by Chrome. The preview listener has an independent native TLS check before Quilldrop opens either download address. The signed proof and confirmation are checked separately.

## Recovery

- **Private preview shows “404 — No portal here”** — In the browser profile Quilldrop opened, check that you are using the same OpenAI account and workspace as the Codex chat. The embedded preview can work while a separate browser is signed in to another account. If the proof download times out, select **Got a 404? Try these steps** in Manual or Automatic. Check Downloads and choose **Retry verification** while pairing is active. If the preview has expired, start a new pairing. A missing download alone cannot establish the HTTP status.
- **Chrome or tab closed** — Choose **Restart Chrome & reconnect**. A paired session reopens its chat. Inspect any unsent draft or previous send before retrying. A new pairing requires a fresh **Start secure pairing** action. If a proof request failed, inspect the existing connection line in Manual before sending another setup ZIP.
- **A reply did not arrive** — Quilldrop offers **Retry download** after 60 seconds or on reconnect with a pending file. Check Downloads first. The button makes the previous link eligible again, without resending the message. Verified files are moved to Trash when unchanged. Keep unrelated and edited files for manual review.

- **No Chrome** — Install Google Chrome or Chromium, or continue in Manual. Reopen Chrome after a crash. If the dedicated profile is busy, quit that instance and retry. Never delete profile locks or copy another browser's profile.
- **Waiting for a composer** — Check the selected Cloud workspace, login, existing drafts and pending transfers. A generic ChatGPT account alone does not prove Cloud access. A changed layout may require updated browser rules. New-chat binding requires the unique check reference to appear in the submitted user turn.
- **No reply file** — Use ▶ beside the inbox status to step through Downloads troubleshooting. Automatic sends downloads to the system Downloads directory and switches the watcher there. On systems without a configured downloads location it tries an existing home Downloads folder. Direct links require a same-origin `/backend-api/files/` address and a matching session filename. For the Codex file viewer, Automatic looks for one matching file control, the expected filename, and a Save as item owned by that viewer’s Open menu. If the controls cannot be verified, save the file yourself and choose Resume. Open an encrypted reply in Manual if necessary.
- **Interrupted pairing** — Switch to Manual to inspect the URL and connection line and retry verification. Never treat a status text file as authenticated. A red result requires ending the session.

## Browser rules v1

The packaged selectors, button labels and login labels are in `protocol/rules/browser.json`. The schema is `v1`, and the integer revision increases per change. This data cannot add navigation origins, scripts, file paths, actions or verification exceptions. Selectors do affect which visible controls are recognized. Only use trusted rules.

For local testing in an unpinned build put a reviewed copy named `browser.json` in the app data directory, beside `Workspace`. Reopen Automatic with Start to reload it. A local override takes precedence and is labeled Local rules. Delete the override to restore bundled settings. A pinned build disables the override.

For a distribution already configured with a publisher key, increment the revision in a separate candidate file, for example to 6. From the repository root run the existing publisher tooling.

```bash
bash packaging/macos/sign.sh sign 6 protocol/rules/browser.json --browser
bash packaging/macos/sign.sh verify --browser
```

The separate signed output stays in `~/.quilldrop-publisher/public/browser.json`. Review the source and rebuild to ship a revised configuration.

## Repeatable UI certification

From the extracted project directory, use a Linux build host for full certification. The suites use local fixtures and disposable profiles. They never send live messages or publish a release.

```bash
bash scripts/certify.sh                       # Default plan for this platform
bash scripts/certify.sh --manual              # Setup and Manual browser-to-Java round trip
bash scripts/certify.sh --automatic           # Automatic browser, CDP and receiver matrix
bash scripts/certify.sh --only methods        # Manual transfer only
bash scripts/certify.sh --only codex          # Codex layout with real receiver
bash scripts/certify.sh --automatic-ui --headed
bash scripts/certify.sh --only-watcher --only projects
bash scripts/certify.sh --list
bash scripts/certify.sh --help
```

Use `--only NAME` for any name printed by `--list`. Selectors combine without duplicates. Add `--list` to preview any selection. The flags `--native` and `--linux-keys` select their own groups. Add `--package` to build and scan a local ZIP only after all selected suites pass. With no selector, `--package` runs all suites first. The runner continues after individual failures and exits nonzero if any group failed. See `dist/certification.tsv` for elapsed seconds and pass or fail per group. The UI group also writes `dist/ui-tests.xml` with individual results. The files describe the most recent run that wrote each of them.

| Selection | Coverage |
|---|---|
| `--manual` | `setup` checks the setup archive and verifier. `methods` covers encrypted transfers, replies and cleanup with Java. `drag` uses a Swing source and the Quilldrop HTML in Chromium on private Xvfb. It exercises hover, Escape, returning to the source window and a 32.2 MB drop into the chat window. Java checks the reassembled bytes. |
| `--automatic` | `automatic-ui`, `contract`, `watcher`, `cdp`, `profiles`, `pipe` and three browser layouts named `codex`, `chat` and `legacy`. Each layout exercises a real Java receiver and native verifier with simulated preview transport. |
| `--ui` | Automatic UI, rules, engine, trust, Codex contract and Downloads provider tests. |
| `--native` | Rust desktop, preflight and Chrome pipe. |
| `--linux-keys` | Private D-Bus keyring, publisher signing with encrypted backup and restore, and project storage failures. |
| Other individual suites | `direct` and `java` exercise the receiver. `chrome`, `restart`, `stage2` and `installer` simulate Mac helpers. `thread` and `actions` test handoff and identity. `publisher` tests local signing. `runner` tests command selection and packaging after failures. |

Use Bash, Rust 1.93.0, current Chromium or Chrome, OpenSSL and curl. The full Linux plan needs a full JDK with Swing, writable tmpfs with room for a 64 MB transfer, Xvfb, xauth, xfwm4, Tauri development packages and Secret Service tools. Leave loopback port 3000 available. The receiver is compiled for Java 11 compatibility and exercised in source mode on the selected JDK. The Linux helper checks selected Debian packages before installation. See [platform setup](Changes.md#platform-setup).

The default Mac plan omits Linux-only fixtures. It stages the source outside Downloads and places reports, including `certification.log`, under `~/.quilldrop/build-tools/reports/`. The Mac desktop suite includes two tests that may prompt for Keychain access.

## Build and test

On macOS run `bash Install.command`. On a Debian or Ubuntu desktop, unlock the Secret Service keyring and run `bash scripts/start.sh`. To check prerequisites and build separately, use the commands below. See [Linux desktop](Build.md#linux-desktop) for build options.

```bash
bash scripts/build-linux.sh --check
bash scripts/build-linux.sh --debug
"${CARGO_TARGET_DIR:-target}/debug/quilldrop"
```

The check only reports missing prerequisites. A build installs missing Debian packages using apt with administrator privileges where available. It uses existing Rust and Cargo if the versions match the manifest, otherwise provisions the pinned toolchain under the user cache. Run without --debug for a release build. No system Chrome profile or certificate settings are changed. The build uses the Rust asset generator. The app requires no Python, Node, Playwright or Java runtime on the sender.

Select Chrome or Chromium with QD_CHROME. The Rust runner uses disposable profiles and locally intercepted browser traffic.

```bash
bash certify.sh --ui
bash certify.sh --setup --cdp --profiles --pipe
bash certify.sh --manual --direct --java
```

The native restart test creates a temporary Chrome profile. The browser and desktop tests simulate Codex layouts and native responses. The Java integration exercises the real receiver separately. Before release, test a signed-in new and existing Codex chat, actual file link markup, a multi-part transfer and cleanup on each supported OS.

## Sign-in and questions

The private preview opens in a foreground tab before navigation. Quilldrop blocks its own controls during each proof or shutdown download. Sign in personally in Chrome if requested. A direct download closes its temporary tab. A page requiring attention stays open. The original chat stays separate. If the proof times out after 60 seconds, finish signing in and choose **Retry verification**. This rechecks the original conversation and requests a new proof without uploading setup again. A late, unverified download may need manual review. A missing shutdown receipt remains a warning or block.

   If Codex asks a question, use **Show chat**, respond in Chrome, then **Resume**. Quilldrop does not answer approval questions. Resume checks the same reference. It does not send the request again. A changed interface can require Manual. Watch the pairing explanation (optional media) while waiting.

## Checks and localization v1

[Checks and tests](Checks.md) lists stable IDs and evidence. [Error guide](Errors.md) maps codes to likely causes and fixes. The [provider interface](Providers.md) separates browser actions from local verification. The footer Testing shortcut has been removed. Choose **Checks** after pairing. In Automatic expand **Optional questions** for the encrypted round trip, recall exercise, privacy questions and read-only follow-up. These optional messages are editable and require a deliberate send. Manual retains the same actions inside Checks.

Automatic asks for 24 observations alongside a signed receipt. A legacy six-field report leaves additional observations unknown. The unsigned report cannot authorize a transfer, release a key or prove erasure. Original privacy questions about model exposure and recall are asked even when exposure is expected. A raw FAIL on those two negative statements displays as EXPECTED. Missing evidence remains UNKNOWN. Backend retention is a separate question. The receiver can read plaintext and the platform may retain it. No test establishes secure erasure. Review warnings before trusting an unpinned receiver.

Bundled [English](../web/locales/en.json) and [Spanish](../web/locales/es.json) cover check names, status summaries and Automatic error explanations. The rest of the wizard remains in English. The [registry](../web/locales/registry.json) fixes identifiers and report order. Append new identifiers and preserve existing meanings. Version incompatible formats separately from selector revisions. Keep protocol tokens independent of translations.

At startup an unpinned desktop reads UTF-8 JSON from `Locales` beside `Workspace` in app data. For example, a browser UI locale of es-MX loads bundled Spanish, then optional `Locales/es.json`, then `Locales/es-mx.json`. An unsupported language starts with English. Restart Quilldrop to reload. Use regular files of at most 128 KiB. Unrecognized keys, malformed values and unsupported versions cannot change actions. A partial override can look like this.

```json
{"schema":"v1","checks":{"TEST-SESSION-KEY-001":"Clave de sesión local liberada"}}
```

## Continuing with limited evidence

A green handshake requires valid proof, a verified shutdown receipt, a saved identity pin and confirmed handling of both downloads. If only the optional identity pin is absent, yellow shows a warning with **Continue**. A missing shutdown receipt or incomplete download cleanup offers **Continue in degraded mode**. A missing pin, shutdown timeout or cleanup uncertainty stays in Checks after you continue. A rejected proof or signed acknowledgment remains red. A rejected cleanup receipt leaves the session waiting for valid evidence. A user may explicitly end locally with remote cleanup unconfirmed.

After pairing, repeated missing controls or an unfamiliar browser result pause Automatic while keeping the engine, key and Downloads watcher in the open app. **Browse manually** takes you to Manual. Inspect Chrome first in case Send already happened. **Check chat again** probes the bound conversation without sending anything. If the page is still unfamiliar, Automatic stays paused. Closing Chrome requires reconnecting. The app cannot keep a remote process alive or restore a live key after the app quits.

## Downloads health

Choose the status icon in either mode. A check means that the last folder scan succeeded. An exclamation mark signals a file problem. A cross indicates a folder access failure. A pause or ellipsis means monitoring is stopped, starting or catching up. The panel shows the time, queue and matching files. **Check again** restarts the Downloads check. The play button opens the walkthrough. See [support reports](Diagnostics.md).

The filename checker accepts only the selected session prefix Quilldrop- followed by 16 hexadecimal digits, a hyphen and a supported suffix. Pairing accepts pairing-reply.json and fingerprint.txt. Replies use reply-0001.asc or numbered parts and groups such as reply-0001.1+0002.2.asc. Closing also accepts cleanup.asc. All phases can receive unsigned status.txt. A browser copy number like (1) before the extension is allowed. Incomplete downloads, unrelated sessions and extra extensions are ignored. This filter cannot replace content verification.

A scan attempts at most 12 reads. Pending files take priority over later arrivals. Invalid unchanged content gets four attempts. A file permission failure retries with a delay capped at 30 seconds. Directory access failures back off separately. If a file vanishes before a read, Quilldrop waits for a new download. Automatic also flags an expected download that remains unverified after a minute. Before requesting another copy, check Chrome for a pending approval or a completed download.

## Ports

Automatic passes a dedicated pipe to Chrome. The standalone Mac test scripts use a loopback debugger on an OS-assigned port. The receiver is separate. Its private Cloud preview requires port 3000 and listens on all IPv4 interfaces inside the workspace. Use only an isolated environment with a private authenticated preview. Do not publish or forward the port. On conflict the receiver refuses setup before writing pairing files. Leave the other process alone. Use a different workspace with a free port. A different preview port would require coordinated updates to the receiver, host validation, prompts and shutdown checks.

## Signed content and agent versions

Prompts and selectors ship with the build. See [local signing](Publishing.md). The agent can return QD_BLOCKED_1 PORT if an existing service prevents pairing. No ZIP is sent after a blocked prerequisite. A late conflict can occur after the upload. The receiver reports it before creating pairing files.

Automatic accepts the original single-line prerequisite response or an optional suffix like `CODEX=0.0.0 RUNTIME=26.1118.11504`. Only CODEX_VERSION and CODEX_PRIMARY_RUNTIME_BUNDLE_VERSION are requested. Unknown or all-zero versions are recorded as null. These are unverified diagnostic hints. Neither the browser UI version nor access to a particular tool can be inferred from them. Compatibility still depends on the actual prerequisite checks.

## Matching a response

Every Automatic submission starts with a fresh public ID such as `QD-11223344556677889900`. The reply must start with the same ID, followed by whitespace and the result. This also applies to setup, questions, file links and cleanup. The visible ID helps separate turns. It cannot authenticate a sender. Quilldrop still verifies the protocol, session and encrypted files independently.

   If Codex asks for approval, review the request in Chrome. Choose **Resume** after answering. If you sent an unrelated message or the ID is missing, ask Codex in that chat to repeat only its last protocol result with the original ID first. Avoid pasting the ID or filename into another user message. Resume rechecks the same chat without resending the files. Ambiguous replies stay paused. Inspect the chat before using Manual.

## Drag regression on Linux

Run `bash scripts/certify.sh --only drag` on Linux with Xvfb and xfwm4. A Swing source drags a 32,200,014-byte file to the Quilldrop web UI in Chromium on a private display. The test checks hover, Escape, return to source, release, splitting and Java reassembly. If X11 offers no file type, the fixture cancels before release, checks for an unchanged draft and clears hover before repeating the gesture up to four times. A file offer, failed hover assertion or drop ends eligibility for retry. This tests the Chromium UI path. Native WebKit and Finder need separate checks.

## Receiver lifetime and recovery

The Java preview listener closes after the acknowledgment or its ten-minute deadline. A proof has a 60-second window. The Java command loop has no inactivity timer. Transfers expire seven days after invitation creation. Expiry rejects further transfers and does not by itself stop a process blocked on stdin.

A chat URL and an environment ID cannot prove that the original receiver is still running. If only the browser disconnected, reconnect to the same chat and check the outstanding reply before sending anything else. If the receiver lost its key, save the project and any needed attachments, end locally if a signed receipt cannot be obtained, then start a new pairing. Local closure leaves remote cleanup unconfirmed. A saved project cannot revive a previous session key.

## File viewer

Browser v1 revision 5 recognizes a compact **More controls → Open options → Save as** menu as well as a direct **Open options** menu. Quilldrop checks the expected filename and menu ownership before saving. If the viewer is unfamiliar, save only the expected encrypted file to Downloads. Quilldrop verifies its contents. Choose Resume if still prompted. Never authorize a command just because a request ID matches.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
