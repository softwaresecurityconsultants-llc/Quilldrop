# Quilldrop 0.5.70 · Connections and data flow

[Where messages are decrypted](Where-decryption-happens.md)

Use **Manual** or **Automatic** for a Codex Cloud conversation. Use the **CLI-only check** to test a Codex sign-in and conversation memory without a browser. Use **Direct** to exercise the desktop page, Java receiver and cleanup in a controlled Linux test.

For the separate [interactive API Chat launcher](API.md), build the test tools and use non-sensitive examples.

## Build and choose a test

Run commands from the source root. Building sends no prompts. The test build may download build dependencies.

| Command | What it produces or runs |
|---|---|
| `bash scripts/build.sh` | Regular debug app. Manual and Chrome transfers plus API key storage, model access checks and a disposable pairing test. |
| `bash scripts/build.sh test` | Builds `dist/qd-test`, `dist/qd-cli-check` and `dist/Connection.html`. The amber **TEST BUILD** preview shows Chrome, API, CLI and Direct. It simulates setup and sends nothing. |
| `dist/qd-cli-check --check-launch` | Check that Codex CLI starts on macOS or Linux without creating a chat. |
| `dist/qd-cli-check` | Two live synthetic prompts. Requires a signed-in CLI. No browser, Java, Quilldrop UI or additional agents. |
| `bash tests/direct/run.sh local` | Deterministic Linux integration test. No model request. |
| `node tests/api/panel.js` | Start the test API tab with a local Java receiver. Add `--live gpt-5.4` for a paid hosted test button. |
| `node tests/api/session.js --live gpt-5.4` | [Hosted Java receiver](API.md) with direct file retrieval. Four billable API calls plus container costs. |
| `bash tests/direct/run.sh api` | Two billable Responses calls after local Java decryption. |
| `bash tests/direct/run.sh cli --capture` | Same scenario with two live Codex CLI turns. Saves test frames and logs in a new directory under dist. |
| `bash scripts/certify.sh --ui` | Local browser fixtures. No live account needed. |

Run `codex --version` and `codex login status` on the test computer. If necessary, run `codex login` and complete the browser flow. A saved login can expire. The live checks consume usage and create saved CLI threads. Use synthetic inputs only. To override discovery, set QD_CODEX_BIN to an absolute executable path.

[Watch the Linux CLI test](video/cli.mp4) · [Direct operator guide](../tests/direct/README.md) · [Automatic setup](Automatic.md)

### Check local command launch on macOS or Linux

From the source root, run the following in Terminal.

```bash
bash scripts/build.sh test
dist/qd-cli-check --check-launch
```

The check launches only `codex --version` in a temporary directory, waits up to ten seconds and validates the output. It uses no model prompts and creates no chat. A pass confirms that the executable starts. It does not validate a sign-in, network connection or browser action. If the executable is missing, install Codex CLI separately. The launcher searches absolute PATH directories and `~/.local/bin`. On macOS it also checks `/opt/homebrew/bin` and `/usr/local/bin`. Set `QD_CODEX_BIN` to a trusted absolute executable path if needed.

For all native regression groups available on the current operating system, run `bash certify.sh`. This includes offline CLI process tests. macOS can ask for access to disposable Keychain entries. The full Direct receiver scenario still runs on Linux. The Windows strategy remains experimental. Running `dist/qd-cli-check` **without** the flag starts the two-prompt live test.

## 1 · Manual and Automatic

The two desktop modes use the same protocol. The person moves the files in Manual. In Automatic, the Chrome DevTools Protocol (CDP) drives a dedicated browser profile.

```text
Your computer                         Codex Cloud workspace
──────────────────────────────────    ──────────────────────────────
Quilldrop prepares signed setup  ───► Cloud chat and Java receiver
Check proof and confirmation     ◄──► temporary HTTPS preview

Message + attachment
  │ Quilldrop encrypts
  ▼
Encrypted parts + instructions   ───► Java opens the request
                                      │ readable content
                                      ▼
                                      Agent and model service
                                      │ readable answer
                                      ▼
Downloads inbox                  ◄─── Java seals the reply
  │ verify and decrypt
  ▼
Quilldrop chat

Signed end request               ───► Receiver cleans session data
Verify receipt and release key   ◄─── Signed cleanup receipt
```

The browser sees file names, transfer prompts and encrypted parts. The recipient can read the content. For Manual, use Copy introduction, attach the setup ZIP, choose Connect and follow the pairing steps. For Automatic, choose Start, sign in, review the destination and choose Check & pair. A drop or upload alone does not confirm delivery.

## 2 · Headless CLI alone

```text
Local Rust check          Local Codex CLI             Model service
  random code ──stdin───► codex exec --json ──HTTPS──► readable prompt
  compare answer ◄─JSONL─ thread ID + answer ◄──────── model answer
  recall prompt ────────► resume by exact ID ────────► same conversation
  check lowercase ◄────── final answer ◄────────────── model answer
```

The second prompt omits the code. A pass requires the correct lowercase answer from the same thread. JSONL describes event formatting. It provides no encryption or retention guarantee. This route has no Quilldrop signature or encrypted attachment exchange. The standalone check is functional. A Java-free desktop chat using it remains a design proposal.

## 3 · Direct with the CLI backend

```text
Linux test machine
  Desktop page  ── encrypted request parts ──► protected Java receiver
                                                   │ opens message
                                                   ▼
  Simulated browser and pairing                 Rust DirectChannel
                                                   │ id, turn, request,
                                                   │ synthetic attachment
                                                   ▼
                                               CLI via stdin
                                                   │ HTTPS
Remote model service                               ▼
  Reads the prompt and returns an answer ─────► CLI JSON events
                                                   │ id, answer, note
Linux test machine                                 ▼
  Rust checks request ID and reply format ────► Java seals the answer
  Quilldrop verifies and displays reply ◄────── encrypted reply file
```

The first turn includes an eight-character synthetic code. The reply includes a copy of the attachment supplied locally by the fixture. The second turn asks for the code in lowercase without sending the attachment again. The test checks the displayed answers, the saved attachment, duplicate suppression, stale references, pause and resume, signed cleanup and key release. It uses a real Java receiver and simulated pairing. A verified message does not independently establish the receiver’s identity.

Direct uses Chromium to exercise the page. The headless model call itself needs no browser. It uses a separate CLI prompt in [cli.txt](../protocol/ai/api/codex/cli.txt) followed by a JSON object. The Cloud prompts and protected JAR are unchanged.

## 4 · What each Direct backend receives

| Backend | Where the readable data goes | How it remembers turn one |
|---|---|---|
| local | A deterministic responder in the test process | A Rust string |
| cli | The signed-in Codex CLI and remote model service | Exact saved CLI thread ID |
| workspace | A test directory holding readable requests and replies for a host agent | Same host agent for both turns |
| responses | OpenAI Responses API over HTTPS with a separately supplied API key | The adapter includes the prior turns in the second request |

The Responses backend sets store to false. This alone is not a guarantee of deletion. It can incur API charges and must be invoked explicitly. No live Responses API request is part of the CLI checks.

## 5 · Implementation map

See [the strategy diagram](Providers.md) and [hosted API results](API.md). The map below covers the desktop and Direct test adapters.

```text
Regular desktop                         Linux test build
desktopTransport()                      DirectChannel
  └─ CdpProvider                           └─ DirectBackend
       └─ FileSystemProvider                    ├─ JavaLoopback
                                                ├─ WorkspaceAgent
Standalone qd-cli-check                         ├─ ResponsesBackend
  └─ cli::Session ◄─────────────────────────────└─ CliBackend
       └─ Launcher
            ├─ UnixLauncher     Linux / macOS
            └─ WindowsLauncher  native codex.exe
```

The runner accepts a single complete answer. It tolerates surrounding whitespace and a single JSON fence. It rejects conflicting answers, unexpected thread IDs, stale request IDs, invalid fields and oversized output. Each CLI turn has a 90-second deadline and a 4 MiB limit per output stream. A transient pre-launch failure gets one retry. An uncertain send is never automatically replayed. Inspect logs before starting another run.

**Platform limits.** The Direct harness uses Linux, Java and writable tmpfs at /dev/shm. The test supplies a synthetic CODEX_THREAD_ID to Java. The actual CLI thread ID comes from the thread.started event. Neither is proof of Cloud identity. The regular Cloud receiver requires a Linux environment. Native macOS and Windows CLI launches remain untested. A Windows launcher strategy alone does not establish Windows desktop or test harness support.

**History and cleanup.** The standard project snapshot stores the web URL and transcript encrypted on the device. CLI history and web history need not match. The proposed project extension would record the connection and optional resume ID without credentials. A signed cleanup receipt covers the receiver session only. CLI history, service records, test captures and saved projects have separate lifetimes.

## 6 · Desktop chat and the command line

The important question is where Java opens the file. In a local Codex workflow the client on your computer communicates with a remote model service. It can run approved tools locally and return their results to the service. The [Codex app server](https://developers.openai.com/codex/app-server/) supports clients communicating with the Codex engine. In local mode the desktop starts a bundled helper and keeps a local connection open. The helper runs the agent loop and talks to the online model. In Codex Web, the browser contacts the cloud backend and a worker runs the helper in the workspace. The model can request a tool action. The helper runs permitted actions and sends back their results. See OpenAI’s [App Server architecture](https://openai.com/index/unlocking-the-codex-harness/) and [agent loop](https://openai.com/index/unrolling-the-codex-agent-loop/).

In Quilldrop’s Direct + CLI test, Rust explicitly starts `codex exec`. The test handles the introduction and signed setup ZIP locally using a simulated browser and a real Java receiver. The CLI receives the instructions in `protocol/ai/api/codex/cli.txt` and a readable test question. The first turn includes the eight-character sample as text. Rust gets a thread ID and the final answer from JSON events. The answer contains a request ID, answer and short note. The second invocation uses `exec resume` with the recorded ID and asks for the lowercase code from memory. Java encrypts the result locally for Quilldrop.

This tests file handling, request matching and cleanup. For a user who wants the message to stay encrypted until it reaches a remote receiver, the local CLI arrangement does not provide that property. The standalone CLI check skips Java entirely. The hosted API experiment moves Java into a remote container. See [the comparison](Message-flow.html).

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
