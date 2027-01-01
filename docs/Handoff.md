# Archived Quilldrop 0.5.62 handoff

For current instructions see the [README](../README.md) and [build guide](Build.md).

Start with [manual pairing](Browser-Verification.md), [projects](Projects.md), [providers](Providers.md) and [tests](Test-report.md). Keep the native relay isolated from the shipping manual UI. No extension installation is needed. For the next Mac acceptance run, verify both requests in the default browser, Keychain creation and removal, Finder drag, inline media playback and a signed end. Finish older sessions before updating.

## Live test to run next

1. Copy the introduction, attach the matching ZIP and send both in one chat. Paste that chat's URL and QD_CONNECT line into Quilldrop. Choose **Open in browser** once. Allow the two browser downloads unchanged. Expect the challenge and signed shutdown receipt to verify.
2. Send a sample message and a follow-up. Check that each answer appears once. After each verified answer, the matching encrypted reply in the watched Downloads folder should move to Trash. Try the second reply with the app in the background. Check that manually saved attachments remain.
3. Exchange a small text attachment and save a readable copy. End via the signed request. Download the encrypted cleanup receipt to the watched folder. Keep the app open until it reports Cleanup verified.
4. Before New Chat, choose Checks → After session → Copy questions. Paste in the same paired chat. Check the reported receiver exit, temporary directory removal, setup folder removal and retained remote encrypted deliverables. Confirm the readable copy is still on the Mac.

## What cleanup means

The Mac inbox handler checks the session filename and envelope. For a verified reply it builds the message and attachment links before requesting Trash. The native handler compares the file metadata and bytes. It rejects links and retries a transient Trash failure only while identity and metadata match. A failed move can leave a file behind. No scan removes old sessions. A manual import outside the watched folder stays in place.

After a signed end, the receiver checks its private temporary directory is absent and signs an encrypted receipt. The bridge attempts to remove the unchanged setup files after writing the receipt and before exit. It preserves the separate encrypted output folder. The receipt covers only the receiver's temporary directory check. Tool records, conversation context and copies elsewhere can remain. The challenge does not independently attest the identity of the AI service.

## Development

Edit UI sources in `web/ui/`, packaging in `web/engine/packages.js`, Java in `receiver-java/original/` and prompts in `protocol/ai/api/codex/phases/`, polling in `provider.js` and native inbox operations in `crates/desktop/src/`. Run `bash scripts/build.sh --assets` after changing sources. The preview is part of Receiver.java. See [test report](Test-report.md) for commands and [receiver details](Receiver-Methods.md) for the file lifecycle.

A previous Mac run briefly remained at Waiting for signed receipt and then verified. The cause was never confirmed. If it recurs, check the exact download filename, selected inbox, pending browser downloads and any verification error. Drop the original receipt directly into the running app before considering local exit. Record version and timing without sharing file contents or keys.

## Default browser verification in 0.5.62

The installed desktop app accepts a Codex conversation URL and a complete QD_CONNECT line. The user can paste them in either order. Keep the user in control of invitation uploads, message delivery and End Session. In Manual, only the two verification navigations are automatic. Manual cannot identify a particular signed-in tab. See [Automatic](Automatic.md) for dedicated profile behavior. Sign in to the owning account in the OS default browser first.

| Step | Responsible component | Expected result |
|---|---|---|
| 1 | Codex and Java | Verify the public setup package and prerequisites. Require an owner-only preview. Start the temporary listener and retain the original receiver. |
| 2 | web/ui/chat.js | Validate both fields, normalize the supported conversation address and disable repeated submissions. Open in browser starts the challenge. |
| 3 | crates/desktop/src/preview/mod.rs and main.rs | Validate the exact preview host, pin and UUID. Require system trust and apply the selected TLS policy. Generate a fresh nonce and open only the constructed HTTPS proof request using the OS URL handler. |
| 4 | Default browser and preview gateway | Authenticate the browser session. Save the unchanged proof JSON to the standard Downloads folder. The browser uses its own trust and proxy settings. |
| 5 | Rust verifier and session engine | Check the signed response, freshness, nonce, host, thread, fingerprint and invitation binding. Verify the encrypted proof. Sign the acknowledgment only after acceptance. |
| 6 | Desktop and receiver | Repeat the host and TLS check, then open the acknowledgment in the default browser. Java returns a signed receipt and closes the temporary listener. The message receiver remains in the JVM. |
| 7 | Desktop | Verify the receipt and show the result. After validation, move matching unchanged proof and receipt files to Trash. Review any warning before continuing. |

The native URL opener receives a constructed URL through an internal callback. No general browser-opening command or clipboard transfer is needed for these two requests. The OS can start a browser, choose another profile or retain URL history. Never include real verification URLs, identifiers or tokens in bug reports. Platform authentication and browser trust are separate from the native TLS probe. The observed sign-in redirect and HTTP 401 do not establish what gateway software, WAF, internal TLS or logging policies the provider uses.

## Failure and recovery checks

- An invalid host, missing thread, failed required TLS check or rejected proof must leave messaging locked. A successful URL handoff alone proves nothing about delivery.
- If the browser fails to open, check the OS default HTTPS handler. If prompted to sign in, use the preview owner's account. A proof timeout allows a fresh attempt within the receiver's lifetime. Keep the original invitation and use a fresh challenge.
- Each download has a 60-second watch window. Inspect the standard Downloads folder for pending downloads and suffixes. A custom message inbox does not redirect these downloads.
- A missing closing receipt after timeout gives a warning. An invalid receipt or failed confirmation launch blocks messaging. Check the original receiver before starting over. A receipt does not prove the port stayed closed.
- An independent receiver pin and valid receipt are needed for green. Missing independent identity or incomplete file retirement can produce yellow. Red prevents sending. Platform logs may retain decrypted content even after a successful end.

## Independent Daybreak review prompt

Review Quilldrop 0.5.62 as an independent defensive security reviewer. Trace the signed invitation, browser challenge, encrypted exchange and signed end from source. Verify the claims above against the code. Review URL construction, gateway assumptions, restricted roots, wrong profiles, replay handling, timeouts, signature checks, file ownership, duplicate downloads, Keychain lifecycle, project deletion and cleanup scope. Use only local fixtures and temporary keys. Avoid live services, publishing, real accounts and production credentials. For each finding give severity, file and line, evidence, user impact, proposed fix and a regression test. Separate confirmed defects from assumptions and checks that require a real Mac or the provider. List tests actually run and recommend whether to release.

## Mac acceptance matrix

Run with an already-open signed-in default browser, then with it closed. Repeat with a second profile and another default browser. Verify no tab is closed by the app, no verification URL reaches the clipboard, and duplicate clicks cannot start a second attempt. Check both downloads and a delayed login. Confirm sign-in cannot substitute for proof. Check the two local lessons using the arrows beside Conversation URL and Connection line. Finish with the live exchange and cleanup checks above. Record only browser family, app version, timing, result and sanitized errors.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
