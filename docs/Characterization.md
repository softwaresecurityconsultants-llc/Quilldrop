# Browser checks in Quilldrop 0.5.55

## What worked on public pages

Google Chrome on Linux reached ChatGPT signed out. A harmless request for a downloadable file returned “Log in to create and download files for free.” The signed-out Codex page showed a landing page without an editor. There was no live file to save. Public access can vary by browser, account and rollout.

## What the local tests establish

Open [ChatMock.html](../tests/fixtures/qa/ChatMock.html) in Chrome to try the offline interface. Use sample data. The mock simulates a chat, file selection and replies without connecting to an AI account. Its controls and file links are fixtures. It cannot run a receiver on its own.

| Browser fixture | Expected handling | Linux results |
| --- | --- | --- |
| ChatGPT classic | Recognized editor and upload input | Java and Node passed |
| Codex classic | Recognized editor and upload input on a local conversation route | Java and Node passed |
| Codex observed | ProseMirror textbox outside a form, no file input, no familiar message markers | Automatic paused. Manual simulation passed with Java and Node |

The observed layout uses the reported control counts. Those counts did not identify a real attachment menu or file link. The manual test driver simulates user actions with fixture controls. A profile label alone cannot establish login. Use Manual for this layout until a signed-in test confirms the actual controls.

The test harness routed browser traffic to local fixtures, clicked Send to simulate the user, and compared browser file hashes with the inputs. Local receivers processed the equivalent files. Each of six runs exercised 11 uploaded files and eight Chrome downloads saved to a temporary Downloads directory. The harness compared downloaded bytes with the originals before engine verification. All six recovered 32,000,500 bytes from two encrypted parts. The real challenge ran locally. These checks do not establish production HTTPS preview access, browser download preferences or the Mac inbox watcher.

## Startup and failures

* 19 checks used disposable persistent profiles in Google Chrome 159 on Linux. Fifteen ordinary tabs remained open through dedicated profile launches and repeated restarts. Tests included both profiles occupied, release, stale and reused process IDs, and refusal to switch a bound session. The profile tests call the Rust selection logic and use Playwright to launch Chrome.
* 36 adapter checks exercised the production page script, including hidden answers, ambiguous connection lines, wrong sessions, foreign links and duplicate download prevention.
* The desktop simulation checked progress, cancellation and a delayed lock. The Mac Rust targets were type-checked for Apple silicon and Intel. A native Mac launch and a signed-in live transfer remain unverified.
* A lock on the selected chat page describes the certificate check for that page. It cannot independently authenticate the remote receiver or prove what happens after TLS termination.

## Reproduce on Linux

Use a current Chrome or Chromium, Rust 1.93.0, JDK 21 and writable tmpfs. Leave port 3000 free. Earlier measurements include a retired experimental receiver.

```sh
bash tests/run-browser-matrix.sh
```

Set QD_CHROME to the installed executable if discovery fails. No API key or saved account is required. Keep the live Mac acceptance check separate. Leave ordinary Chrome open, start Automatic with the dedicated profile, verify the intended conversation, review the draft before sending, and verify the signed cleanup receipt before closing.

## Additional regression results

Both previously captured proxy certificate chains were rejected by the restricted-root verifier with an issuer error. The Java receiver compiled against release 11 and passed a direct exchange on JDK 11 and 25. All 17 file provider, engine and trust tests passed with the locally cached jose 6.3.1 package after the fresh npm installation was incomplete. This result predates the browser-only test port.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
