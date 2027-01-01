# Direct channel for Linux test operators

Start a later session by pasting [Resume.txt](Resume.txt). Run from the source root on Linux. The script uses the project bootstrap for Rust, Chromium and Java 21. It needs writable /dev/shm and GNU timeout. No browser login is needed. Use a trusted, disposable test workspace.

```bash
bash tests/direct/run.sh local --capture
cargo test --locked -p quilldrop-publish --bin qd-test --features direct-tests direct::
```

Add `--show` on a Linux desktop with DISPLAY to bring the test page forward. With `--capture`, numbered PNGs in session-N.frames show each labeled step. These are stills. The script prints a new private directory under dist with results.tsv and one log per run. Logs include model notes. Keep them local. Every run starts a fresh process and profile. Use `--runs 1` through `--runs 50`. Local batches continue after a failure. Live batches stop on the first error. A timeout means delivery may be unknown. Inspect the run before starting a new session. Never replay a pending send.

## Backends

* **local** uses a deterministic Rust responder after Java opens the synthetic request. It tests file handling and memory without a model.
* **workspace** uses a fresh host agent per session. Run `bash tests/direct/run.sh workspace --runs 3 --capture` asynchronously. On each WORKSPACE READY line, supply that exact directory to one new agent with no inherited conversation. The shell cannot create a host agent itself. The same agent answers both turns, waiting for each request. Allow 240 seconds per reply. A mailbox is a coordination mechanism, not an OS sandbox.
* **api** (alias **responses**) uses `bash tests/direct/run.sh responses` only after explicit authorization for two potentially billable OpenAI Responses API requests per run. Supply OPENAI_API_KEY through a private environment. QD_MODEL defaults to gpt-4.1-mini. The request includes synthetic decrypted text, the sample code and this run’s previous turn. It uses store=false and the native TLS policy described in [the API preview](../../docs/API.md). This setting alone does not establish deletion. The key goes through stdin and is excluded from the browser environment. Never paste it into prompts.

### Workspace agent prompt

> Work only in the specified session directory. Read session.json and then request-1.json. Answer from this conversation. Write a single JSON object with string fields id, answer and note to reply-1.tmp and atomically rename it to reply-1.json. Copy the exact current ID. Wait for request-2.json, answer from memory using its new ID and repeat with reply-2.tmp and reply-2.json. Leave all other files untouched.

## Coverage

The fixture loads the desktop page in Chromium, uses Automatic controls and the production CDP parser against ChatMock. It verifies the setup signature, Java receiver proof, encrypted round trips, file bytes, context recall, explicit Resume, repeated clicks, duplicate delivery, signed cleanup and key release. Synthetic stale replies and questions exercise interruptions. The agent supplies answers and prose. The harness creates receiver packets and file links. Tauri commands, browser account, preview, acknowledgment, download transport and file saving are simulated. A passing run does not certify a live site, native key store or assistant operation of Java.

The Rust Channel dispatches start, send, capture and close. Each DirectBackend owns one conversation. The desktop still uses its existing browser provider. The fixture bridges these at the test boundary. A future CLI adapter can implement DirectBackend. No CLI is invoked here.

Only the Linux QA binary with the direct-tests feature exposes this channel. The desktop has no selector. Normal certification runs offline browser regressions including mode switching. Its historical direct group tests preview traffic independently of these optional runs.

## Codex CLI on Linux
For a launch check on Linux or macOS, use `dist/qd-cli-check --check-launch` after the test build. It only runs `codex --version`. The Direct integration below requires Linux.
Once built with `bash scripts/build.sh test`, run `dist/qd-cli-check` for a separate two-turn live check without Java or Chromium. See [Methods and data flow](../../docs/Methods.md).

Run from the source root. Use Java 21, Chromium, the pinned Rust toolchain and a writable tmpfs at /dev/shm. Use a full JDK. The desktop always sends the original Receiver.java. The --receiver option selects a comparison build artifact only. Use bash tests/receiver-matrix.sh to exercise compiled variants locally.

```bash
bash scripts/certify.sh --ui
bash tests/direct/run.sh local
cargo test --locked -p quilldrop-publish --bin qd-test --features direct-tests
```

For a live run, sign in to Codex on the test machine. The following command uses your Codex quota for two prompts. If necessary, set QD_CODEX_BIN to the absolute executable path.

```bash
bash tests/direct/run.sh cli --capture
```

The fixture runs the real desktop page with a simulated browser and pairing flow. The Java receiver opens synthetic encrypted requests locally. Rust passes the test question, request ID, turn number and synthetic attachment text to the CLI via stdin. The model service receives readable data over HTTPS. The second turn resumes the exact saved CLI thread. Signed cleanup releases the receiver session key. It does not delete CLI history, captures, test logs or service data.

The CLI test only accepts the two known questions and a synthetic eight-character attachment on turn one. Keep real project data out of this fixture. A timeout, invalid reply or process failure ends the session. Inspect the log before starting another run. Only a transient failure to spawn the process can trigger one launch retry.

The existing browser-specific UI suite uses fixtures. Only the Direct scenario sends the two live turns. Compare the two displayed answers, the saved attachment, duplicate suppression and signed cleanup. Wording in completion notes may vary. The Java receiver requires Linux. macOS and Windows are not certified for this harness.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
