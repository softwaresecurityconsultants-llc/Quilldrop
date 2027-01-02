# Browser pairing and receiver verification

**Quilldrop protects the journey, but the recipient still needs to read the message.** Platform logs may retain decrypted messages. A verified challenge means the proof matched the connection line, conversation and invitation. The platform has not certified ownership of the key.

Use the default browser and profile signed in to the account that owns the preview. Your OS may reuse a window, start the browser or prompt you to choose a profile. Quilldrop cannot select a specific tab.

## Pair a new chat manually

For repeat use, you can [prepare a Codex Cloud environment](Cloud-preparation.md) before pairing.

1. Use the installed Mac app with a signed-in Codex Cloud chat. Use a browser profile that can access the owner-only Cloud preview. Leave Chrome's normal certificate checks on.
2. Copy the introduction, attach the matching signed setup ZIP and send them together in a new compatible chat. This public package contains the receiver code and invitation. Your private key stays on the Mac.
3. Choose **Connect** or paste the full QD_CONNECT line directly into the app. Copy the address from your browser. Use https://chatgpt.com/local/ or https://chatgpt.com/c/ followed by a lowercase UUID. The address alone cannot establish receiver capability. Either order works. A syntactically valid connection line clears a previous readiness error. It does not prove identity or unlock chat. The Java 11+ check requires the exact QD_READY_1 from java Receiver.java check. The executable javac need not be on PATH.
4. Choose **Open in browser** once. The desktop requests the proof, verifies it and opens the signed acknowledgment automatically. If your browser asks, allow the two downloads to the standard Downloads directory. The watcher polls every 300 ms for up to 60 seconds per file. It ignores partial downloads, unexpected names and duplicates with suffixes. A custom messages inbox does not change this folder. Retry reuses the invitation and URL with a fresh nonce.
5. The signed proof contains the receiver artifacts. The Mac verifies it before sending a signed acknowledgment. The temporary listener sends its signed closing receipt and then closes. The receipt binds the original nonce, host, thread, supplied key and acknowledgment digest. A receipt records the receiver’s shutdown action. It cannot independently prove ongoing port closure or secure erasure. A missing receipt after timeout produces a warning. A failed verification blocks messaging. Check the receiver in the original chat. The server also closes on receiver exit or after ten minutes.
6. The Mac rechecks the filename, file type, single link, inode, modification time and SHA-256 before asking macOS to trash the verified file. This applies to the current proof and shutdown JSON only. Older downloads, renamed copies and other files are left alone. Trash can retain recoverable copies. The receiver remains active until signed cleanup or process exit.

## Who checks access?

The workspace must have an owner-only preview. The platform gateway handles browser authentication before forwarding traffic to the temporary Java listener. A 401 or sign-in redirect is consistent with an access check. Neither proves a WAF is present or identifies a network restriction. The desktop cannot inspect gateway policy or login state. It never needs a browser password, cookie or exported token. Never switch to a public preview to work around a login problem.

## What crosses the network

```text
Mac                         Default browser           Cloud receiver
signed public invitation -> chat and ZIP -----------> checks + method startup
connection line          <- chat <------------------- preview host + key pin
Desktop checks preview TLS with system trust and compares eight restricted roots
fresh challenge          -> signed-in browser ------> /download/random-nonce
Downloads watcher        <- attachment JSON <-------- signed pairing evidence
verify thread, origin, nonce, time, pin, invitation, method and encrypted proof
signed acknowledgment    -> same browser -----------> verify Mac session signature
                            signed receipt    <------ close pairing listener
encrypted requests       -> chat file exchange -----> live receiver until End Session
```

The helper checks the preview host before releasing each URL. [System trust](Certificate-trust.md) is required. The eight bundled roots are an additional requirement in strict mode. The browser can have different proxy and trust settings. Manual mode uses the default browser. Automatic mode opens verifier-generated links via CDP and checks Chrome’s certificate evidence for chatgpt.com. Proof and receipt signatures and bindings remain mandatory.

The server sets Content-Disposition to attachment with Quilldrop-<nonce>-proof.json and Cache-Control to no-store. The one-use client challenge lasts 60 seconds. Retry generates a different random nonce. The server can serve repeat requests before closure. It remembers up to 64 issued nonces for acknowledgments, each accepted for at most 90 seconds. The acknowledgment is a session signature covering a purpose label, invitation ID, nonce and receiver fingerprint. URLs can leave metadata in history and logs. They contain no private keys or chat text.

## If a step fails

- **QD_BLOCKED** means stop. The receiver requires Linux, a persistent terminal, writable tmpfs, a real CODEX_THREAD_ID, private preview access on port 3000 and file exchange. Java also needs working Java 11+ source-file execution. The agent must confirm the preview access policy and shell lifetime. The bridge checks the ID format, host syntax, listener, runtime and method readiness. It cannot independently establish the platform's access policy or future process lifetime.
- **TLS or connection failure** blocks the link. A system-trusted chain outside the restricted set shows a warning and blocks only in strict mode.
- **404 — No portal here** can appear if the browser profile that opened the link uses a different OpenAI account or workspace from the Codex chat. Check both even when the embedded preview works. A missing download alone cannot identify a 404. In Manual or Automatic, open **Got a 404? Try these steps** with Enter and close it with Escape. Check Downloads. If the listener is still active, choose **Retry verification** to request a fresh challenge without sending setup again. If it has closed, clean up the old receiver and use **New Chat** for a new pairing.
- **401 or timeout** can mean a different browser profile, a renamed download, an inaccessible preview, an incorrect clock or an expired window. Check Downloads and the active profile. Do not export cookies. Retry while the same receiver is available. If the window has expired, stop the old receiver and remove its session scratch data before starting again.
- **No shutdown receipt** means early shutdown is unconfirmed. The ten-minute deadline runs in the live process. Suspension can delay it. This timeout only closes the preview. It never expires the chat or guarantees deletion.

## Interception limits

| Situation | Result |
|---|---|
| Additional corporate CA installed but unused | No effect by itself |
| Direct preview uses a system-trusted CA outside the restricted list | Warning by default. Blocked in strict mode. |
| Browser-only proxy changes a proof while the original connection line remains intact | Signature or binding fails |
| Proxy sees the download or suppresses the acknowledgment | Metadata exposure or delayed closure is possible |
| Attacker can replace both the chat-provided connection line and the endpoint | Matching attacker-controlled proofs remain possible |
| Recipient reads messages or tools retain records | Content can remain available after cleanup |

A thread hash is a consistency check. Anyone who knows the ID can compute it. Independent authentication still needs separately trusted evidence. Preserve any receiver authority pin already configured.

## Check results

* Green means the receiver proof, confirmation and signed shutdown receipt matched and an independent receiver pin was configured. Verified pairing files were retired.
* Yellow offers **Continue with warnings** or **Prepare end request**. Read the reasons for missing pin, unconfirmed listener shutdown or unretired downloads.
* Red blocks messages on verification failure. Correct a pre-pairing error before retrying. After a failed acknowledgment, end the session and start fresh.

These checks concern pairing. Session cleanup requires its own encrypted receipt.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
