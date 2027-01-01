# Quilldrop API handoff · 0.5.69

**Interactive chat works in a separate test launcher.** The desktop API tab remains a disposable pairing check. See [run instructions](API.md), [class diagram](Chat-strategies.svg) and [live mini screenshot](video/api-chat.png).

Four fresh final sessions each passed pairing, a dropped numbers.txt, a model answer, a follow-up with a 1,010,000-byte random binary and an empty file selected through the file picker, all three browser download comparisons, signed cleanup, session key release and container deletion.

| Model | Only in numbers.txt | Answer | Follow-up adding 7 |
|---|---|---:|---:|
| GPT-5.4 mini | 16 and 15 | 31 | 38 |
| GPT-5.4 mini | 19 and 29 | 48 | 55 |
| GPT-5.4 | 19 and 22 | 41 | 48 |
| GPT-5.4 | 40 and 21 | 61 | 68 |

Earlier development runs included three headless probes and two UI runs. Two completed. The others detected a different opening command, an incomplete shell sequence or a different cleanup command. A short Bash launcher now fixes the operation and uploaded filename. The checks still require the expected commands, correlated IDs, stage markers and verified encrypted artifacts. No automatic paid retries. Results demonstrate the tested exchanges and cannot guarantee future availability.

**Budget.** All nine containers acknowledged deletion. 33 Responses calls and nine 1 GB sessions cost an estimated $0.344 this revision. With earlier estimates the running total is about $1.46 of $10. Billing was not independently checked. System trust passed with a restricted CA warning. The API key and tool transcripts may be exposed to TLS inspection.

**Regression checks.** 36 Node tests, nine deliberate mutations, 46 browser checks and the local Java exercise passed. Chrome integration captured the upload from a simulated chat page, opened that exact copy with Java and matched a random file token in the verified reply body and returned attachment. No live Codex Web account was used.

**Open work.** Independent receiver identity is unconfirmed for both modes. Use non-sensitive data. Interactive API commands and outputs may appear in plaintext in Responses tool records. The test bridge uses a private environment key. Native interactive Keychain integration, full macOS tests, privacy review, fault recovery and release certification remain open. The model reads short text previews and the receiver returns originals. General document understanding and new model-generated files remain outside this test.

## Historical handoff · 0.5.68

**At 0.5.68** API test mode exercises real encrypted transfers using generated samples. The desktop API controls manage credentials and run checks. Connect discards the test container. Dropping a file into Chat does not route it through the API. [Watch the live sample](video/api.mp4).

## 0.5.68 startup investigation

Mini reproduced the failure once before the change. The shell reported completion with exit zero and empty stdout and stderr. Five listing checks found no ready artifact. The response alone cannot explain the service-side cause.

The sender now requires the shell tool and asks it to wait for one command. The test accepts exactly the expected command, a completed call with a matching result ID, exit zero and the exact stage marker. Quilldrop still retrieves and verifies the artifacts independently. Only metadata reads can repeat. No paid turn is silently retried. The desktop pairing probe also requires shell use. It remains a separate path.

| Hosted exchange after change | GPT-5.4 | GPT-5.4 mini |
|---|---:|---:|
| Development checks | 2/2 | 3/3 |
| Final protected receiver | 3/3 | 3/3 |
| Additional recorded test panel run | — | 1/1 |

All 12 completed two messages, three attachments, byte comparison and signed cleanup. One persistent Java process handled each exchange. All 13 containers including the failed reproduction had deletion acknowledged. The results cover a short test series. They do not establish a long-term success rate or prove receiver identity. Only system trust passed in this environment. An inspecting gateway could see the API credential. Strict mode would block these calls.

**Estimated incremental cost ≈ $0.49.** 49 Responses calls across 13 one-GB sessions at $0.03 each. GPT-5.4 used 18,721 input and 1,502 output tokens at $2.50/$15 per million. Mini used 27,214 and 2,348 at $0.75/$4.50 per million. Including the prior $0.355 and roughly $0.27 earlier estimate gives about $1.12 total. No invoice check. The additional $5 was unnecessary.

**Offline regression results.** 23 Node tests passed. Seven deliberate regressions failed individually before the restored checks passed, including accepting empty output and a foreign call ID. Chromium passed 46 rules, engine, watcher, trust and contract checks plus five focused desktop UI checks. The Linux disposable keyring and local signing checks passed. The recorded panel used the environment key separately. Full certification and native macOS tests remain outstanding.

## What works

| Surface | Verified behavior | Boundary |
|---|---|---|
| Desktop → Automatic → API | Masked draft, replace, forget, certificate check, model access, estimated budget and disposable pairing | The saved key stays in native storage. Connect tests only pairing. |
| Local API test | Java opens two encrypted messages, replies with three attachments and signs cleanup | Local Java requires Linux tmpfs. |
| Hosted API test | One container, one persistent Java process, four Responses calls and direct artifact retrieval | Synthetic echoes only. No live user documents or model-authored answers. |
| UI | Manual, Chrome, API, CLI and Direct have distinct content. API follows Pair → Transfer → Verify cleanup. | CLI and Direct remain previews here. Launch the test panel to enable the API exercise. |
| Trust | System trust is mandatory. Restricted roots trigger a warning or block in Strict mode. | Live runs used the default policy and received a restricted-CA warning. An inspecting proxy could see the API key. |

The Linux credential test in the earlier revision used a real disposable GNOME keyring and a Chromium-to-Rust test bridge. The new multi-turn test reads OPENAI_API_KEY from the launching environment. It does not exercise the desktop keyring or send the key to the test page. No macOS Keychain, installed WebKit window or full certification run was performed for this revision.

## 0.5.67 results and failures

The Java receiver opened a UTF-8 note, a 1,010,000-byte random binary and an empty file. The sender compared all 1,010,055 bytes plus the expected numbered filenames. It rejected wrong request numbers, suppressed replay, checked the signed receipt, confirmed key release and requested container deletion. Two encrypted parts travel in a single upload. A successful run proves this specific exchange and key continuity, not the identity of the initial recipient.

| 0.5.67 hosted trials, including development builds | Completed | Stopped safely |
|---|---:|---:|
| GPT-5.4 | 2 | 2 |
| GPT-5.4 mini | 1 | 5 |

These trials span code changes. They are a debugging record, not an estimate of service availability. An early response exceeded the original 2 MB cap. File downloads now allow 3 MB, with a boundary test. One mini trial produced an unexpected shell action and was rejected. Other failures remained at setup with missing artifacts, sometimes despite a zero shell exit code. Bounded listing checks did not resolve all cases. The final launcher uses a short Bash setup command. GPT-5.4 completed all stages with it. Mini completed an earlier revision but did not pass with the final launcher. No paid call automatically repeats.

**Budget ledger.** OpenAI acknowledged all ten container deletions. This revision used 21 Responses calls. GPT-5.4 reported 11,772 input and 998 output tokens, and mini reported 8,667 input and 886 output tokens. Using [standard prices](https://developers.openai.com/api/docs/pricing/) and ten 1 GB sessions at $0.03 each yields approximately $0.355 for this revision. Earlier work used part of the original $5 authorization. The exact account balance and invoice were not checked.

## 0.5.67 independent verification

- Linux desktop Cargo check passed with warnings. Twenty-two Rust runner tests and thirteen Node API tests passed.
- The browser watcher, engine, trust and contract groups passed 31 tests. Four focused desktop UI tests passed with simulated native services. The checks include masked input, switching back to Manual, secret clearing, absence of Chrome controls in API and disabled paid actions.
- The preview checks use Chromium at widths of 390 and 800 pixels. They inspect headings, active steps, selected tabs, visible and hidden controls, help, error recovery, and a switch to Chrome during an API test. The bridge is simulated for these regression tests.
- The mutation suite works on private copies. It restores the old Chat step, the wrong Manual title and a Chrome video on API. It also removes the container binding check and relaxes binary decoding. The suite requires failures on broken copies and successful checks after restoration.
- The hosted test uses the real Responses service and Java receiver. A file list, model statement or successful shell exit alone cannot count as a pass.

## Reproduce from the extracted folder

Build first. Use Node 22 or later, Chromium, Java and zip utilities. The optional panel needs Playwright. See [API setup and results](API.md) for details.

```bash
bash scripts/build.sh test
bash tests/api/red-green.sh
node tests/api/session.js
node tests/api/panel.js --check
bash certify.sh --only contract
```

For a separate paid test, configure OPENAI_API_KEY privately, then use `node tests/api/panel.js --live gpt-5.4` and choose Run paid test. Opening dist/Connection.html alone simulates setup. A provider-side budget is separate from Quilldrop's estimate.

## Earlier priorities at 0.5.67

1. **Independent identity.** The public Responses container API exposes no documented signed measurement tying a fresh challenge and receiver key to an approved Java program. OpenAI domain secrets and Agents vaults use outbound proxy placeholders. A broker must verify independent evidence before endorsing a receiver. Do not sign arbitrary submitted fingerprints. No domain secret was provisioned. See [the research and source links](API.md#independent-authentication).
2. **Startup reliability.** Track larger runs across time and investigate any missing markers or artifacts. Never use a model claim as proof, retry paid turns silently or relax file binding. Test expiry, partial uploads, disconnects and deletion failures before promotion.
3. **Product workflow.** Add user-selected content only once identity is established. Wire a long-lived API strategy to the desktop composer, native keyring, attachment picker, Downloads alternative, cancellation and signed end. Test large files, pagination and maximum attachment counts. Establish per-session accounting with explicit authorization before additional paid calls.
4. **Release gates.** Run the installed Mac and Linux apps with disposable credentials. Check Keychain prompts, locked storage, Strict TLS, restart, window close and clipboard behavior. Run full certification and independent code review.

## Where to work next

| Area | Source |
|---|---|
| Desktop mode selection | web/provider.js, web/ui/automatic.js |
| Native API and system keyring | crates/desktop/src/api, crates/desktop/src/identity/keystore.rs |
| Shared message protocol | web/engine/session.js, web/engine/jose.js, receiver-java/original/Receiver.java |
| Test-only sender and Java supervisor | tests/api/session.js, tests/api/receiver.js |
| Test bridge and four-tab panel | tests/api/panel.js, tests/fixtures/qa/Connection.html |
| Regression tests | tests/api/session.test.js, tests/api/red-green.sh, tests/browser/contract.js, tests/browser/automatic-ui.js |

For each future run append the version, model, launcher, attempts, last verified stage, receipt and deletion status, token usage, estimated cost and unresolved issue. Never record credentials, raw API errors or private data.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
