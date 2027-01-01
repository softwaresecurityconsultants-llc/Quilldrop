# Where Quilldrop messages are decrypted

[Explore each path in the interactive guide](Message-flow.html)

![Where Java opens a message on each path](Message-flow.png)

**HTTPS goes from the CLI to the cloud service.** It protects traffic in transit. The service terminates TLS and can read the submitted prompt. Running the CLI locally does not mean the model runs locally.

| Path | Who decrypts the request? | What goes to the cloud? |
|---|---|---|
| Manual or Automatic (CDP) | Java in the Codex Cloud Linux workspace opens the Quilldrop files. | Encrypted files and readable transfer instructions. The cloud receiver opens the files there. The agent and model can use the readable content. |
| Direct + CLI test | Java on the Linux test computer opens the Quilldrop files. | The CLI sends the readable synthetic prompt and attachment text to the model service over HTTPS. |
| CLI-only check | No Java receiver or Quilldrop encrypted file is involved. | The CLI sends a readable test prompt over HTTPS. |
| Direct + local test | Java on the Linux test computer opens the Quilldrop files. | No model request. A local scripted responder answers. |

## What can be read after HTTPS ends?

Imagine an attachment containing the word ORCHID. On the web path, the upload service receives an encrypted file. Java in the cloud workspace opens it and can read ORCHID. With Direct + CLI, Java opens the file locally first. The model service receives ORCHID as part of the prompt. Sending only the text still discloses the word.

| Path or stage | What is encrypted? | What is readable, and by whom? |
|---|---|---|
| Web · setup | HTTPS protects the upload. A signature authenticates the invitation. | Setup instructions, public keys, session identifiers and expiry can be read by the receiving service. Signing alone hides nothing. |
| Web · after HTTPS ends | The message and attachments are still inside encrypted Quilldrop files. | The service sees transfer instructions, outer filenames, sizes and links. Java in the cloud workspace opens the files. The agent can then read the question and attachment contents. |
| Hosted API test | Quilldrop encrypts the message before upload. | The Java receiver opens the sample in a hosted shell and returns an encrypted echo. The host has access to opened data. |
| Direct + API | Java opens the local test file before the API request. | Rust sends the readable question and sample over HTTPS. The model service sees both. |
| Direct + CLI · before HTTPS | Quilldrop encrypts the local request file for Java. | Java on the Linux test computer opens it. Rust passes the question and synthetic attachment text to the CLI in readable form. |
| Direct + CLI · after HTTPS ends | TLS protects the network hop. There is no remaining Quilldrop encryption on the model prompt. | The service can immediately read the prompt and included file text. No cloud Java step is needed. The original test file stays local. |
| CLI only | HTTPS protects the request and reply on the network. There is no Quilldrop envelope. | The CLI and the service can read the prompt and reply. Any tool output included in later prompts is readable by the service too. |
| Direct + local | Quilldrop encrypts the local request and reply files. | Local Java and the scripted responder can read the data. No model service receives a prompt. |
| Replies | Web Java encrypts the reply in the cloud. Direct Java encrypts it locally. CLI traffic uses HTTPS. | With Direct + CLI, the model service, CLI and Rust can read the answer before Java seals it. Quilldrop opens the reply for display. CLI only returns readable JSON directly. |
| History and logs | Neither HTTPS nor Quilldrop file encryption covers every saved copy. | Screen captures, logs, exported files and saved conversations can contain readable text. Storage encryption, access controls and retention depend on the system. This test cannot verify provider storage or deletion. |

A cleanup receipt confirms the receiver’s reported cleanup for that session. It says nothing about saved CLI threads or provider copies. Deleting a local thread cannot establish that server records were erased.

## Two different handshakes

**Quilldrop pairing** establishes a session between Quilldrop and its receiver. Quilldrop encrypts each message and its attachments for the receiver. The receiver opens the message, prepares a protected reply, and returns it to Quilldrop. The Direct test simulates the browser pairing flow and uses a real Java receiver. It does not demonstrate independent Cloud identity verification.

**The TLS handshake** establishes a protected network connection between the CLI and the HTTPS service. The CLI authenticates its account separately. Once the connection exists, requests and responses travel encrypted on the network. A connection can carry more than one request. TLS does not keep the data secret from the service that receives it.

## Example · Direct with headless Codex CLI

```text
Linux computer running the test                     Cloud service

Quilldrop chat
  │ Quilldrop-encrypted request file
  ▼
Java receiver decrypts the file
  │ readable test question and code.txt contents
  ▼
Rust formats a request and calls Codex CLI
  │
  └───────── TLS-encrypted HTTPS traffic ──────────► Service reads prompt
                                                    Model produces answer
Codex CLI ◄──────── TLS-encrypted response ─────────┘
  │ readable answer in JSON events
  ▼
Rust checks the thread and request IDs
  │
  ▼
Java receiver encrypts the reply
  │ Quilldrop-encrypted reply file
  ▼
Quilldrop verifies, decrypts and displays it
```

For the first turn, Rust passes the eight characters from a synthetic attachment to the CLI. The original attachment file is handled locally. The second turn asks for those characters in lowercase without sending the attachment again. The CLI resumes the same thread. Each model request still uses HTTPS.

## What stays on the computer?

The tools and CLI process run on the computer that launches them. For the Linux tests that computer was a hosted Linux workspace. A CLI running on a Mac would run its tools on that Mac. The current Java Direct harness requires Linux and writable tmpfs storage. The standalone CLI check does not require Java, Chromium or a Quilldrop receiver.

A signed cleanup receipt covers the receiver session. It does not delete CLI history, service records, screenshots, logs or saved projects. The live checks save CLI threads so that later prompts can resume them. A saved thread is not necessarily visible in a web chat. Server retention depends on service and account settings.

See [Methods and data flow](Methods.md) for build commands and the other test backends.

## Follow one message through three paths

Suppose you type **“Open the documentation in my browser.”** Three different things must happen. Software reads the message, the model interprets it, and an authorized local tool performs the action. A signature can authenticate a message without granting it permission to run a command. Never treat decrypted text as a shell command.

### 1. Codex Cloud through Manual or CDP

**Where does the browser open?** Java runs in the Cloud workspace. An ordinary tool launched there acts on that workspace. Reaching your computer would require a separate authorized integration. The desktop's dedicated Chrome controller handles transfers and pairing. It is not a general command channel for the remote receiver.

```text
Your computer                       Cloud workspace
Quilldrop → browser  ── setup ────► receiver starts
                     ◄─ connection details and proof
Quilldrop verifies ──── signed acceptance ──► receiver
                     ◄─ preview shutdown confirmation
           ── encrypted request + transfer prompt ──► Java
                                                     ↓ opens request
                                                agent reads text
           ◄── encrypted reply + visible link ─────── Java
Quilldrop opens and verifies it
           ── encrypted end request ───────────────► Java
           ◄── encrypted cleanup receipt ─────────── Java
```

| Phase | What crosses the boundary | What the recipient checks |
|---|---|---|
| Setup | A setup ZIP, instructions and integrity information. The signed invitation includes the session ID, public keys, method, expiry and identity information. Treat setup metadata as readable. | The receiver checks the invitation and its signature. Private session keys stay with their owner. |
| Connection | The Cloud side returns a QD_CONNECT line with a preview host and a fingerprint. The browser obtains a fresh signed proof. | The desktop checks the preview host, thread binding, time window, fingerprint and one-time challenge. |
| Pairing | The receiver returns public keys, a fingerprint and a signed, encrypted readiness proof for the invitation. The desktop signs an acknowledgment. | The desktop checks the inner proof, method, expiry, key fingerprint and trust policy. Java checks the acknowledgment and returns a signed listener-closing response. |
| Later turns | Request text and attached file data travel inside signed, encrypted parts. Outer names, counts, sizes, timing, routing references, status text and transfer instructions may be visible. | Java opens the parts and validates the session and sequence. The recipient can now read the question and files. |
| Reply | Java returns the signed, encrypted reply file. A link, status or completion message can be visible in the browser. | Quilldrop opens it locally, checks the signature and matching request, suppresses duplicates and displays readable text. |
| End | The signed, encrypted end request carries a fresh challenge. The receipt returns that challenge and a removal result. | Quilldrop checks the receipt and waits for outstanding replies before releasing the session key. |

The short-lived preview listener closes after acceptance or timeout. A listener-closing response does **not** end the conversation. The Java receiver stays available for subsequent turns. Manual and Automatic differ in who moves the files. Neither requires your desktop to run Java for the Cloud route.

### 2. Direct with a headless CLI backend
**Who decides what to do?** The Java process waits for commands. Rust sends `{"op":"open","paths":["request.asc"]}` to Java. Java verifies the file and returns readable data to Rust. Rust then starts the CLI. This is a separate local call, not a new pairing. In a tool-enabled conversation the model can request an action, the local tool checks permission and runs it, and the CLI may send the result back to the model. Java does not interpret the message or launch a browser. The test only accepts the two synthetic questions. When the answer arrives Rust asks Java to seal it using `op: reply`.


**Who opens the browser?** In a general local integration, a local tool could open it after permission checks. The test harness intentionally accepts only two synthetic questions and never executes arbitrary instructions from messages. Chromium is running separately to test the Quilldrop page. Opening that test page is not a response to a model instruction.

1. The test starts the protected Java receiver on the Linux host, checks the signed setup and simulates the preview exchange. Java and Quilldrop hold separate session keys. The harness supplies a test thread ID. The CLI's real thread ID is different.
2. For each turn the test passes encrypted files to Java. Java reads them locally. The handler receives readable text and can read the staged test attachment.
3. Rust passes a method-specific instruction plus the request ID, turn number, question and synthetic attachment text to the CLI over standard input. This local pipe does not add Quilldrop encryption.
4. The CLI submits readable context to the service over TLS. The CLI returns JSON events. Rust checks the thread and the answer object containing the request ID, answer and short note. A progress note may appear in test logs.
5. Java signs and encrypts the answer. The test includes a local copy of the original attachment on turn one. The UI checks the reply, displays it and suppresses a duplicate.
6. Turn two resumes the exact CLI thread. The original attachment field is now empty. Conversation context can still contain the first turn. Signed receiver cleanup and CLI history are separate.

**Other Direct backends** use the same test boundary. The local responder needs no cloud model. The workspace backend writes readable test JSON to a directory for another agent. The Responses API backend sends synthetic content and prior turns over HTTPS with a separate API key. Direct by itself does not specify a privacy policy.

### 3. Standalone headless CLI

```text
Local caller → readable prompt → Codex CLI
                                      │ HTTPS request
                                      ▼
                                 Cloud model
                                      │ HTTPS answer or action request
                                      ▼
Local caller ← JSON events  ← Codex CLI → local permission and tool checks
                                                 │ if authorized
                                                 ▼
                                         Local tool or browser
```

The standalone test signs in through the CLI account and starts a saved thread. It sends a random test code and checks the reply. The next command resumes that thread by ID and asks for the lowercase form. It uses no Java, encrypted Quilldrop files, preview handshake, web chat or signed cleanup. Its prompts explicitly ask for no tools.

For a normal CLI session on your Mac, an allowed local action runs on the Mac. Tool results that become model context can travel back to the service. Browser access requires suitable tools, permissions and a graphical session. A headless remote Linux process cannot open a Mac window just because both computers use the same account.

## Who actually starts a program?

Two different launches are possible. Only the first is required to ask a question.

```text
1   Quilldrop test on Linux
    Rust → starts codex exec → prompt over stdin → model service via HTTPS
    Rust ← reads JSON events ← CLI receives the answer over HTTPS

2   Optional tool use in a normal tool-enabled CLI session
    Cloud model proposes a tool call, such as opening a URL
         ↓ HTTPS
    Local CLI checks the tool, policy, sandbox and any required approval
         ├─ blocked → action does not run
         └─ allowed → local tool asks the operating system to open the URL
                        ↓
                     tool result may return to the model over HTTPS
```

On a Mac a local tool could use the system’s `open` utility. The model requests an action. The local program performs any operating system calls. A shell, a dedicated browser tool and a remote tool server can have different permissions and run on different machines. A tool request and its result can be part of the same CLI invocation even when they require additional network exchanges.

In Quilldrop’s test, Rust uses `std::process::Command` and piped input and output. It starts `codex -a never exec --sandbox read-only --skip-git-repo-check --json -` in a temporary directory with a 90-second timeout. Later turns add `resume` and the thread ID. The prompt is input data. Quilldrop never passes the model’s final answer to a shell.

**Read-only still permits some commands.** The approval setting disables interactive escalation requests. The synthetic prompt asks for no tools. That instruction alone cannot disable tools. This harness has no handler that turns “open my browser” into an operating system command.

## How to read the security indicators

- **Signed** means a signature can be checked against a key. It does not conceal the signed data.
- **Encrypted Quilldrop file** means the intended receiver must open it. The implementation signs the message before encryption. The session uses ES256 signatures and RSA-OAEP-256 with AES-256-GCM for protected envelopes.
- **HTTPS** protects a network connection. It does not hide a prompt from the service that processes it. A TLS handshake may be reused across requests. It is separate from receiver pairing.
- **Verified reply** means Quilldrop checked the protected message and its relationship to the request. An unconfirmed identity warning can still be present without an independent trusted receiver fingerprint.
- **Session closed** does not prove server-side deletion or secure erasure. A retained CLI thread can still recall earlier synthetic content after the Java receiver has closed.

### Source references

[Desktop session](../web/engine/session.js) · [Envelope format](../web/engine/jose.js) · [Java receiver](../receiver-java/original/Receiver.java) · [Cloud contract](../protocol/ai/api/codex/README.md) · [Direct test](../tests/direct/scenario.js) · [CLI adapter](../tests/direct/cli.rs)

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
