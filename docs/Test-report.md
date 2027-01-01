# Historical test notes through 0.5.60

These are archived results. Commands and receiver variants below describe older releases. For 0.5.62 use `bash certify.sh` and the [current certification instructions](Automatic.md#repeatable-ui-certification).

# 0.5.60 verification report

The manual desktop workflow uses Open in browser. The native verifier opens the proof and acknowledgment through the default browser. See the [engineering handoff](Handoff.md) for the live acceptance plan.

- Browser UI regression via tests/test_setup.py passed with a simulated native bridge. Covered browser launch failure and recovery, staged verification without copying links, project operations, setup signatures and seven local lessons.
- bash tests/preview.sh passed with the real Java receiver, Rust verification and simulated preview transport. The dispatch test checks malformed hosts, TLS refusal, both URL shapes and failed launches. The transport substitution applies only to the temporary test copy.
- cargo check --tests passed on Linux targeting Intel and Apple silicon macOS. Rust reported a deprecation warning for the ring default provider. The checks do not exercise macOS Launch Services, real signed-in browser profiles or Keychain prompts.
- The Codex screen in the address lesson is a real capture with an illustrated sample address bar. Desktop scenes use the local UI harness. No production credentials are required for playback.

The following results are historical. Older browser integrations, alternative receiver methods and earlier steps are not the current product instructions.

## 0.5.59 manual Codex Cloud preview

The Codex adapter, engine, rule validation, trust and file provider suites passed. Browser tests covered the status codes, signed pairing fixture, project lifecycle, keyboard and drop handling, help playback and cleanup scoring. Java source checks include supported, absent and malformed thread evidence. The real Java receiver and Rust verifier worked with a simulated signed-in preview in a Codex-style browser fixture. Earlier upload stress tests recovered 32,000,500 bytes with both two 32 MB parts and five 8 MB parts. The signed shutdown response precedes actual socket closure. Local tests checked a subsequent connection failed and the receiver still worked. Final checks ask for six read-only reports and up to five rechecks at two-second intervals. A report cannot prove physical erasure.

Apple silicon and Intel cargo check --tests passed for desktop and publisher on Linux. The shared provider lifecycle passed with simulated macOS Security Framework calls and isolated Linux Secret Service. The publisher test checked same-revision reuse, signing a second revision, release metadata and missing-key refusal. See [provider tests](Providers.md) and [release review](Release-review.md).

Regular ChatGPT file exchanges do not establish Codex runtime and private preview support. A prior Codex run reached QD_CONNECT, but Cloud TLS interception and preview authentication prevented an end-to-end live run here. A second remote receiver's exit was not independently confirmed. No special CA is included for this environment. Verify the final build on a real Mac and authorized Codex Cloud workspace. No live publishing, App Store submission or notarization was tested.

## Historical reports

Earlier reports below concern previous architectures, including retired features.

# 0.5.58 guided installation

A fresh Google Chrome 159 Linux profile successfully loaded the unpacked package through the Chrome UI and launched the registered native helper. The Rust relay received the installation message. The same Chrome build restricted webRequest securityInfo behind a developer flag. No flag was enabled. Chrome installation succeeded independently of page certificate verification.

The guide fixture passed tests for the five playback commands, clipboard actions, progress across repeated polling, installation signal, narrow window and failure to obtain a certificate chain. Installer simulation, mock worker, startup tests, real native framing and both Mac target checks passed. Native Mac playback and a live signed-in transfer remain unverified.

# 0.5.57 companion preview

The independent worker test passed with mock browser APIs and mock native responses in Google Chrome on Linux. It tested the registered origin, certificate encoding, a staged ZIP, attachment ordering, incomplete and replayed transfers, user Send, connection line and one matching download. The real Rust helper passed framed IPC, version, invalid route, missing chain, command allowlist and disconnect tests. The combined desktop fixture verified no premature command, confirmed setup ZIP delivery and pause on disconnect.

50 page adapter checks passed. The startup simulation, signed setup regression, simulated installer and 12 default Rust helper tests passed. Two opt-in Rust tests were skipped. Desktop and helper type checks passed for both Intel and Apple silicon macOS targets.

Cloud browser policy prevented unpacked extension loading. Real Chrome toolbar installation, real securityInfoRawDer events, Chrome launching the native host on macOS, signed-in production controls and end-to-end Mac transfers remain unverified. Original sign-in and file input limitations may still apply. Earlier results below refer to previous builds.

# 0.5.56 sign-in checks

50 adapter checks passed in Google Chrome on Linux with synthetic pages. Fourteen new cases covered two routes, hidden account menus, a misleading transcript marker, an open account menu with the current history link, disappearance of that menu, a visible named button, a mismatched history entry and explicit login. The narrow startup screen, progress states and cancellation tests passed. No signed-in Mac session was available. Earlier results below describe previous builds.

# 0.5.55 browser testing

[Browser checks and mock transfers](Characterization.md) · [Offline chat mock](../tests/fixtures/qa/ChatMock.html)

Leave everyday Chrome open. Manual is first in the tab bar. Choose it if Codex shows a text editor without a supported upload control.

## Previous results

# 0.5.54 desktop preview

## Automatic startup evidence

* Signed-out Chromium initially rejected the Cloud proxy CA. In a separate temporary browser run Chromium reported secure connections and HTTP 200 for both ChatGPT and Codex. The Rust verifier rejected both captured CDP chains with the issuer error. The live DOM-only login check separately recognized both public pages as signed out. No login, message or private profile was used.
* To replay a public CDP visibleSecurityState sample set QD_TLS_SAMPLE to its JSON path and QD_TLS_EXPECT to issuer or verified. Run `cargo test --manifest-path crates/preflight/Cargo.toml inspect_real_chain -- --ignored --nocapture`. This fixture-dependent test is opt-in.
* 29 synthetic browser checks passed. Both conversation routes were exercised with a mock page and the signed challenge fixture. The local Java and Node handoff tests passed. The startup tests exercise delayed lock release, multiple tabs, sign-out, blocked certificates, lost Chrome, changed controls, cancellation, stale success and manual fallback. Run `python3 tests/startup.py` and `python3 tests/cdp.py` with Chromium and Playwright installed.
* Signed-in production pairing, abnormal native Mac process termination, relocated app discovery, and real macOS signing still require a Mac run. Simulated status checks cannot establish that every Chrome failure will be classified correctly.


Both the desktop and Chrome helper passed cargo check for Apple silicon and Intel macOS targets in Linux. This checks compilation without linking or launching a Mac app. Twelve Rust helper tests passed. The Rust helper tests cover the eight-root policy, rejected certificate evidence, expiry, hostname and preview URL restrictions, navigation and profile handling. Run cargo test --locked --manifest-path crates/preflight/Cargo.toml. The synthetic CDP suite uses Chromium with intercepted pages and checks draft preservation, refused routes, absent controls, exact ZIP bytes, no automatic Send, connection parsing and download selection. The setup simulation checks each waiting state and return to Manual. See [Mac handoff](Handoff.md) for outstanding live checks.

# 0.5.52 Java compatibility and inbox cleanup

See [handoff](Handoff.md) for the live Mac checklist. Local Linux tests used synthetic identities and no real user data. The Java receiver completed a signed bridge round trip and session teardown on Java 11, 21 and 25. The independent verifier and receiver compile with `--release 11`. The desktop setup test checks the selector is absent and exercises the alternative Node engine in a test fixture only.

The inbox regression covers a second reply during chat and while closing. Native tests simulate moving a file, retrying a failure and refusing a replacement, changed bytes, changed timestamps, symlinks and hard links. Cross-checks cover Intel and Apple silicon Mac compilation. Finder and a real signed-in browser still require a Mac smoke test.

## Additional commands

Run the bridge tests sequentially with port 3000 free. Supply installed JDK home paths to the compatibility script.

```sh
bash scripts/build.sh --assets
bash tests/java-compat.sh "$JAVA11_HOME" "$JAVA25_HOME"
bash tests/test_handoff.sh
node --test tests/provider.test.cjs tests/engine.test.mjs tests/trust.test.mjs providers/trust/github/provider.test.mjs
python3 tests/test_methods.py
python3 tests/test_setup.py
bash tests/test_install.sh
rustc --edition 2021 --test crates/desktop/src/transfer/filter.rs -o /tmp/qd-filter-test
/tmp/qd-filter-test
```

# 0.5.51 pairing previews

The earlier animations were removed in 0.5.53. Written pairing help remains.

# 0.5.50 post-session checks

Pair a fresh chat and exchange one sample message. End the session and download the receipt. Before selecting New Chat, open **Checks → After session · Copy questions** and paste into the same paired chat.

Question 13 checks whether the extracted setup folder is gone. A preserved file can intentionally prevent folder removal. Question 14 counts expected and present encrypted replies and checks the encrypted receipt separately. With one completed message, expect one reply and one receipt. These read-only observations depend on access to the original workspace. The signed session receipt alone cannot establish either result.

# 0.5.49 extracted setup cleanup

Local Linux integration tests passed with both Java 21 and Node using a synthetic Mac signing identity. An invalid end file left setup intact. After a verified end the fresh setup directory disappeared, the original ZIP remained, the late encrypted reply was unchanged and decrypted, and the client verified the encrypted receipt. A second run preserved an edited README, a personal file and a symlink while removing the other setup files. The incomplete cleanup warning was expected in that run.

Run `QD_BRIDGE_TEST=1 QD_TEST_MAC=1 node --test tests/engine.integration.test.mjs` with writable tmpfs and port 3000 available. Repeat with `QD_KEEP_TEST=1` as well. These tests use local requests, without a live Cloud preview.

# 0.5.48 signed end requests

The user reported that Quilldrop verified the cleanup receipt after confirmation. The paired chat reported a successful receiver exit, closed TCP port 3000 and removal of the session directory under /dev/shm. The separate setup folder and encrypted deliverables remained. This run predates the revised prompts.

A live receiver asked for confirmation before processing an end file. The updated introduction and full welcome explicitly authorize deletion of the current session keys on a verified signed end request. The end prompt and protocol ask the receiver to proceed in the same turn. Required approvals still apply.

For a live test, pair a fresh chat, exchange a sample message and send the signed end file by itself. Expect the encrypted receipt without a confirmation turn. Wait for Quilldrop to verify it. A separate platform approval may still be required. A filename alone never authorizes cleanup.

# 0.5.47 encrypted replies

In a live test the receiver verified request 0001, then asked for permission to answer. After confirmation, Nova reported that the original receiver was running and port 3000 was closed.

Both bundled introductions now ask for a direct encrypted reply to every verified Quilldrop upload in that chat. The receiver instructions cover uploads sent without accompanying text. Required approvals remain in effect. Custom prompt overrides may need updating.

Live retest for a fresh pairing: send a harmless question as an encrypted file alone. Expect a downloadable encrypted answer in the same turn, with no routine confirmation. Verify the reply in Quilldrop. Repeat with an attachment and check the cleanup receipt at the end. An external assistant may still ask for confirmation.

# 0.5.46 waiting screen

The Chromium UI test with a simulated Mac bridge passed. The progress bar and Chrome reminder appeared while waiting for QD_CONNECT. The bar disappeared on a blocked result. Pasting a valid connection line restored the download instructions and enabled verification with the original URL. The indicator does not track browser activity.

# 0.5.45 pairing and recovery tests

## Live Mac result from 0.5.44

The user reported the following sequence in a fresh chat. The first agent compared the wrong fingerprint and then required a complete JDK installation. The actual Java source check produced QD_READY_1. Node 24, tmpfs, terminal input, thread UUID and preview access were reported available. After the readiness paste and QD_CONNECT, the Mac displayed Challenge verified. Chrome displayed the signed acknowledgment confirmation. The receiving agent reported no TCP listener on port 3000 for IPv4 or IPv6, verified the first encrypted request and replied through the original receiver. The app finally displayed Cleanup verified.

That field test used the earlier confirmation page. Version 0.5.45 adds a signed JSON receipt and automatic recovery. The new native Chrome and Trash behavior still needs a live Mac check.

## Manual checks in order

| Stage | Action | Expected result |
|---|---|---|
| Before setup | Manual → Advanced → Check Codex Cloud prerequisites | Check only capability. No session is created by a readiness keyword. |
| Recovery | Paste QD_BLOCKED_1 RUNTIME with the Java receiver, then paste the genuine QD_CONNECT line | A truncated line stays blocked. A complete line restores Connect and preserves the URL and invitation. |
| Verification | Paste a valid URL. Click Verify in Chrome. | The proof and shutdown JSON arrive in order. Verify the receipt status and inspect Trash. Keep a separate manually named copy to test preservation. |
| Retry | If the first download times out, retry with the original line within ten minutes | The challenge nonce changes. No new invitation is needed. |
| Active | Checks → Test encrypted reply | Review and press Enter. Drag the encrypted row and send the copied instructions. Save the reply. Check the original receiver and port 3000 report. |
| After first reply | Checks → Check recall | Ask about the fictional project and how it was remembered. |
| Active | Checks → Review privacy questions | Review model exposure, key storage, signature checks, listener status and unknowns. |
| Ending | Drag to end, send and save the reply | No active test draft or post-cleanup action should be available while the receipt is pending. |
| Closed | Checks → After session | Paste the read-only inspection into the original chat. Confirm termination and report any unverified claims. |

## Automated checks

Run on Linux with an unused port 3000 in a private test environment, writable /dev/shm, Node 22+, JDK 11 or newer, Python, cryptography, Playwright, Chromium and OpenSSL.

```sh
bash scripts/build.sh --assets
bash tests/test_handoff.sh
python3 tests/test_setup.py
python3 tests/test_methods.py
node --test tests/engine.test.mjs tests/trust.test.mjs tests/provider.test.cjs
bash tests/test_install.sh
```

The local handoff tests cover both real receiver methods, modified responses, incorrect readiness and invitation, invalid acknowledgment, listener shutdown, subsequent encrypted requests, attachments and signed cleanup. The UI suite mocks the native boundary. The installer uses simulated Mac commands.

## Historical results for earlier releases

The former probes and QA launch commands below are retired.

# 0.5.34 release checks

- Six Rust tests cover chain acceptance, expiry, missing or malformed certificates, simulated CDP responses including HTTP 403, proxy routing and tunnels, and the difference between missing Chrome and a failed check. A public certificate fixture from Cert Spotter and Google's WE1 intermediate are used at a fixed December 2026 time only in tests. Neither is a trust anchor.
- Both the GUI and isolated helper passed Rust checks targeting Intel and Apple silicon. The mocked installer covers signing both binaries with the same identity. Run bash tests/test_install.sh and cargo test --locked --manifest-path crates/preflight/Cargo.toml.
- Run python3 tests/test_setup.py
python3 tests/test_methods.py for the simulated desktop bridge, including blocked setup before key generation, retry, HTTP status separation, Mac-only status and signed ZIP verification. The 16 engine and filesystem tests also passed.
- No live Mac TLS handshake, Keychain signing or authenticated chat was tested here. Linux Chromium refused launch with the available system sandbox configuration. No sandbox protections were disabled for the helper. The older .33 visible browser test on the user's Mac passed through ISRG Root X2. Its guided precheck failed before showing the HTTP status. Those observations do not test the new binary.

# 0.5.33 test report

| Scope | Outcome |
|---|---|
| Core and file provider | 16 tests passed, including both receivers and 33,000,000 bytes recovered from two parts per receiver |
| Optional provider | 4 tests passed with signed fixture tokens and simulated public key retrieval. Both real local receivers completed the flow. Mismatched session, method, fingerprints, commit, workflow, issuer, expiry and service failures were rejected |
| GitHub live discovery | Matched the configured issuer and public key URL. Four usable RSA keys at check time. No live Actions job or identity token |
| Independent browser checks | 7 tests passed including same-name private CA substitution, wrong hostname, expiry, malformed policy, missing chain, blocking before saved profile launch and preventing composer access |
| Public certificate samples | Two logged chatgpt.com leaf certificates checked with WE1 and WE6 through GTS R4 passed offline. The WE1 path via excluded GlobalSign R4 failed. This test supplied synthetic browser state |
| Live Chromium | The cloud browser refused the connection with ERR_CERT_AUTHORITY_INVALID. The restricted public issuance lookup also failed closed. No authenticated service trial. Earlier public records were retrieved separately using the environment's ordinary HTTPS settings |
| Desktop and companion | Browser UI checks, signed ZIP checks, simulated Mac installer and both offline companion peers passed. macOS Rust checks passed for Apple silicon and Intel. No live Mac signing, browser profile login or GUI execution |
| Diagram | All four interactive scenarios exercised in headless Chromium |

Offline companion peers use a synthetic page with an explicitly mocked TLS result. These trials validate the guided steps separately from the certificate tests. The headless lab uses a simulated Mac signer. No production identity is certified.

Run python3 tests/fixtures/qa/test_trust.py for the independent verification tests. See [the optional lab](Trust-Providers.md) for its separate dependencies and tests.

## Historical .31 results


Revision 1 checks the exact generated filename against the Mac drag row, published file and clipboard, and the browser link against its download. JDK 21 and Node independently verified the proof and rejected modified ZIP bytes even with a recomputed digest. The Mac introduction measured about 1,050 characters in fixtures. The tests use synthetic signing keys and a simulated native bridge.

The 0.5.31 change moves the verification material into the pasted introduction. The Mac fixture checks for exactly one setup ZIP and checks that both delivery options carry the same proof. The earlier size and stress measurements below apply to the unchanged payload format.

## Setup size measurements from 0.5.30

Sample measurements in bytes for browser setup archives, with freshly generated identities. Actual sizes vary. Signed desktop figures use a synthetic Mac signing callback.

| Receiver | Previous ZIP | New ZIP | Reduction | Single desktop paste, characters |
|---|---:|---:|---:|---:|
| Java | 12,873,319 | 11,240 | 99.91% | 18,215 |
| Node | 1,675,808 | 10,548 | 99.37% | 17,388 |

Base85 used 14,434 versus 15,396 Base64 characters for a signed Java ZIP. Node used 13,599 versus 14,508. The rest is readable guidance and verification material. Character count is different from model token count. A chat can turn long text into a file or truncate it. Use the file option if the paste does not survive.

## Local results

- Both optional single-paste setups were captured from the simulated desktop clipboard, decoded to exactly the ZIP bytes, verified with OpenSSL and extracted. Receiver source matched the repository. Wrong pins, modified archives, missing or stale signatures, unsafe paths, inconsistent identity and signing failure were rejected.
- The engine, provider and receiver suites passed 12 tests. Independent runtime checks covered fixed headers and key handling. Separate real Linux receiver processes handled pairing, signed requests, changed inputs, attachments, replies, end, pending staged files and a delayed reply. The test harness also exercised each method with simulated peers.
- Each receiver reassembled 639,600,000 bytes from 20 reversed parts and matched the original bytes. A missing part failed. This stress test ran before the setup compression change. No real chat transfer limit was measured.
- Browser UI fixtures tested blocked and mismatched capability keywords, recovery, method changes, clipboard updates and cleanup. The companion ran against a mock chat site with real Java and Node processes. The Node trial included a 32,000,500-byte transfer. Simulated drop events do not establish native Mac drag behavior.
- The installer passed mocked toolchain, signing, upgrade and repeat-run tests. Rust passed cross-target cargo check for Apple silicon and Intel macOS. Native Mac execution, Keychain approval, authenticated provider sessions and backend retention remain unverified. A passing test is neither a protocol audit nor a privacy certification.

## Reproduce locally

On Linux use a current Node runtime (tested with 24), a full JDK 21, writable /dev/shm, Python 3 with cryptography and Playwright, Chromium and OpenSSL. Run from the source root. Use the stress option only on a host with ample RAM and tmpfs space.

```bash
bash scripts/build.sh --assets
node --test tests/*.test.mjs tests/provider.test.cjs
QD_TEST_MAC=1 node --test tests/engine.integration.test.mjs
QD_STRESS_BYTES=639600000 node --test tests/engine.integration.test.mjs
python3 tests/test_setup.py
python3 tests/test_methods.py
python3 tests/test_methods.py
bash tests/test_install.sh
python3 tests/fixtures/qa/test_runner.py --peer java
python3 tests/fixtures/qa/test_runner.py --peer node --large
```

For a live trial use sample data. Send a greeting with a fictional name, ask for recall, round-trip a small text file, inspect the optional questions in Checks and end with a signed receipt. Do not infer erasure from a chat's self-report. See [prior observations](privacy.txt).

## Related experiment

[Thread identity and the temporary HTTPS endpoint](Thread-Identity.md) explains the 21 lab tests and why a matching conversation URL cannot authorize pairing. The experiment runs separately from the desktop app.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
