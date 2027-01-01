# Quilldrop engine and desktop client

The desktop app and the headless browser fixtures now use the same session code. A caller can supply text and files, receive encrypted file parts and turn a verified reply back into text and attachments. The caller chooses how to transport those parts.

```text
 Desktop or browser                           Headless client
 web/ui/index.html + web/ui/chat.js                   tests/browser/driver.js
    │   │                                            │
    │   └── provider.js + native desktop services     │
    │       Downloads, drag, save, Keychain           │
    │                                                │
    └───────────►  web/engine/session.js  ◄───────────────┘
                   web/engine/packages.js
                   web/engine/jose.js
                            │
                   public setup and encrypted files
                            │
           caller transports files in both directions
                            │
              Java source receiver
```

## Component boundaries

[TrustProvider](Trust-Providers.md) handles additional receiver evidence. [Browser pairing](Browser-Verification.md) uses the native Rust verifier in crates/desktop/src/preview/mod.rs. The desktop passes browserRequired=true and rejects pair() calls. Only pass verified helper data to pairBrowser(). After success, acknowledge(nonce) signs the server closure request. External adapters must enforce the same trusted helper boundary. The direct API below is for independent test clients. FileSystemProvider transports files. The desktop does not require the GitHub lab.


| Component | Owns |
|---|---|
| [UI](../web/ui/chat.js) and [layout](../web/ui/index.html) | Composer, rendering, local history, clipboard, drag feedback, confirmation dialogs and choosing when to publish or retire files |
| [Provider](../web/provider.js) and [native host](../crates/desktop/src/main.rs) | File transport, polling, platform permissions, signing callbacks, outbox, saving and revealing attachments |
| [Session](../web/engine/session.js) | Key creation, invitation, peer proof and pin checks, request sequence and unique identifiers, encryption, reply correlation, duplicate detection, signed end, receipt validation and releasing key references |
| [Package builder](../web/engine/packages.js) | Templates, selected receiver ZIP, checksum, delegated signature and verifier attachment. It takes host callbacks for signing and overrides. |
| [Browser test entry point](../tests/browser/driver.js) | Uses Web Crypto and reads the local registry, profile and optional public receiver assets. No desktop runtime is required. |
| [Receivers](Receiver-Methods.md) | Remote private keys, verifying the invitation, opening requests, staging attachments, signing replies and reporting cleanup |

The engine and UI share one process in the webview. The boundary is for code reuse. It does not isolate secrets from malicious code running in the same process. The UI receives decrypted content for display. The session API exposes public identity information and keeps its private key in a closure.

## Run without the desktop

Run `bash certify.sh --engine` to exercise the in-memory engine. Linux also supports `bash certify.sh --direct`, which connects it to a real Java receiver using temporary storage. The [integration test](../tests/browser/integration.js) uses synthetic identities and its own setup archive.

## Calling the API

Use one session per conversation. Keep the same session alive between calls. The snippets below describe a single lifecycle. The host supplies the incoming strings and passes outgoing parts to its transport.

```js
// In the browser test controller, driver.js provides both helpers.

const session = await createSession(); // default 01-java21
const kit = await loadPackage(session);
const {welcome, introduction, parts} = await kit.setup();
```

Send welcome as one paste or use introduction with parts. The invitation and setup materials are public. Each part is a named Blob with fields `name` and `blob`. Preserve the bytes and filenames. The optional `storageRoot` describes receiver storage. The session API can be used with just `session.invitation` when a compatible receiver is already deployed.

The default headless example uses a session-signed invitation and checksum. It has no access to the Mac Keychain. For a Mac-signed setup, provide a trusted `identityFor({id,fingerprint})` callback at creation returning the pair `[identity, receiverPin]` and a corresponding `signSetup(digest)` callback to `loadPackage`. The identity and setup signature objects each have public and signature fields. The desktop supplies these callbacks. A separately trusted receiver pin can also be passed as `receiverPin` to session creation. Failing a required signature or pin check must stop the exchange. A key delivered alongside the invitation cannot independently establish first-contact identity.

```js
await session.pair('proof', pairingJsonText);
const result = await session.pair('fingerprint', fingerprintText);
if (!result?.paired) throw Error('Pairing incomplete');

const draft = await session.prepare('Sample', [new File(['hello'], 'demo.txt')]);
const request = session.commit(draft);
const instructions = await kit.prompt('request', {
  number: request.number, count: request.parts.length
});
// Deliver request.parts and the instructions. Retain the parts for retries.
const reply = await session.openReply(encryptedReplyText, {expected: request.n});
if (reply) render(reply.body, reply.files);
```

- Pairing inputs work in either order. A provider can pass a token with each input. Successful pairing returns matching tokens so that only those inputs can be retired.
- Prepare may be discarded without consuming a sequence number. Commit the original draft once. Serialize commits per session. If delivery fails, resend the same committed parts. A committed draft is local evidence of preparation only.
- A reply contains verified route references, body and files with names and byte arrays. Never render untrusted text as HTML. Omit `expected` to accept replies in any order or covering multiple pending requests. For one request per call, supply its numeric `n`. An identical encrypted reply yields undefined on repeat. Invalid signatures and unrelated references reject the call.
- The optional `current` predicate on pairing, reply and receipt operations lets an adapter reject stale work when a watcher changes. Dispose a replaced session. Never persist or serialize the live object as a way to restore keys.

```js
const end = await session.prepareEnd(await kit.prompt('end'));
// A canceled drag can discard end here. For an accepted handoff continue.
session.beginEnd(end);
// Deliver end.parts and obtain the encrypted receipt.
const verified = await session.acceptReceipt(receiptText);
const state = session.status();
```

| Phase | Next action |
|---|---|
| pairing | Collect proof and fingerprint |
| active | Prepare and commit requests, open replies or prepare an end request |
| ending | Wait for a valid receipt. Late replies are still accepted. |
| draining | The matched receipt arrived first. Read outstanding replies or discard local access explicitly. |
| closed | Local key references were released. Start a new session to continue. |

Use `session.dispose()` to abandon local access. It does not send a remote cleanup request. A successful receipt covers the receiver's directory check. Additional scratch files, logs, earlier context and secure erasure have [separate limits](The-Journey.md). There is no idle timer or guarantee that a host will keep the process alive.

## Future transport adapters

The current desktop calls the engine directly. No REST endpoint, proxy, certificate installation or network listener is included. A future authorized integration could accept an ordinary composer message, call prepare and commit, carry the resulting files through a supported transport, then return a verified reply to the same conversation. Keep one engine session per authenticated conversation and never mix attachment sets. Check capabilities on both ends. A service that expects ordinary text cannot interpret encrypted files without a cooperating receiver.

If a separate process becomes necessary, start with an authenticated local IPC boundary. Keep private keys inside the process that owns the session. Define limits, cancellation, retry behavior and per-caller session ownership before exposing a service. Both the adapter handling readable content and the receiving model are within the plaintext trust boundary.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
