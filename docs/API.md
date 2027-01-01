# Quilldrop API pairing and message flow

## 0.5.70 interactive API Chat

[Chart](Chat-strategies.svg) · [API instructions](../protocol/api/Protocol.txt) · [Example reply](video/api-chat.png) · [Results and limitations](API-handoff.md)

Use a Linux test environment with Node 22+, Playwright, Chromium, Java 21+, zip and unzip. Build with `bash scripts/build.sh test`. Set QD_CHROMIUM if Chromium is elsewhere. The API Chat launcher uses the same Chat UI and encryption engine in an isolated browser. The normal desktop API tab performs disposable pairing and does not launch this chat. The test launcher does not read the desktop Keychain.

```bash
# Offline browser exercise, using Java and writable Linux /dev/shm
node tests/api/chat.js --check
# Check TLS before authorizing paid calls
dist/qd-test api-http --check-tls
# Interactive test after setting OPENAI_API_KEY privately
node tests/api/chat.js --live gpt-5.4-mini
```

Review any certificate warnings. Use QD_STRICT_TLS=1 to block a restricted CA mismatch. Select **Start paid API chat** to pair. Type or drop files, or choose **Attach files**, then press Enter. Choose **End Session → Careful** and wait for the signed receipt and container deletion. Save returned files before starting a new chat. The launcher permits up to three starts. Reopen it for more. Each start creates one billable container. Up to six messages plus pairing and closure can make eight Responses requests. This is a call limit, with no account billing enforcement. The receiver waits ten minutes between messages. Close the session promptly.

For an automated paid run, add `--check` immediately before `--live`. Both GPT-5.4 and GPT-5.4 mini are supported. A failure stops the exchange and attempts container deletion. A timeout or interrupted process can leave cleanup unconfirmed. Never assume a paid request was cancelled.

### What the model sees

The launcher sends encrypted files, public setup and shell instructions. Hosted Java opens the payload. The model gets the message, up to two previous turns and the first 1,200 bytes of each TXT, CSV, MD or JSON attachment. Other files supply names and sizes. Java sends the original files back unchanged with the model’s encrypted answer. A returned binary confirms byte integrity only. Limits are 1,800 text characters and three files totaling 1,100,000 bytes per turn.

**Only use non-sensitive samples.** The service and tools can see decrypted data. Responses shell output and commands can contain plaintext, including the model answer, in the API response outside the encrypted file. An HTTPS inspection gateway may see them and the API key. Checking commands after execution detects deviations but cannot prevent them. Avoid untrusted files. Both Chrome and API rely on their hosts and show unconfirmed identity without independent evidence.

## 0.5.68 encrypted attachment test

Use this test to verify the transport without sharing any personal data. Java returns the generated message and files unchanged. The model runs shell commands. It does not compose the reply or supply the pairing proof. A compromised host could still read the decrypted samples.

Build with `bash scripts/build.sh test`. Use Node 22+, Java, zip, unzip and a writable Linux /dev/shm for local tests. The test panel additionally requires Playwright and Chromium. Set QD_CHROMIUM to the browser executable if necessary. The hosted sender needs zip and the test binary. Hosted Java runs remotely.

| Command | Effect |
|---|---|
| `node tests/api/panel.js` | Open the test-build API tab for a local round trip |
| `node tests/api/panel.js --live gpt-5.4` | Open the same tab with a one-use paid test button |
| `node tests/api/session.js` | Run the local exchange without a UI |
| `node tests/api/session.js --live gpt-5.4-mini` | Immediately run a paid hosted exchange without a UI |

For live tests set OPENAI_API_KEY privately in the launching shell. Both hosted commands accept either listed model. Each session creates one 1 GB container and issues at most four Responses requests, one shell call and 1,024 output tokens per turn. The test runner does not enforce an account billing limit. Review certificate warnings with `dist/qd-test api-http --check-tls` first. Set QD_STRICT_TLS=1 to require both trust checks.

The panel opens the built preview with a test bridge. It never passes the API key to the browser. The local test process only permits the fixed exchange. Opening dist/Connection.html directly remains a simulation. Adding `--check` immediately after panel.js runs the button automatically in headless Chromium. Combining that option with `--live` incurs charges immediately. Keep the terminal open until cleanup finishes. No paid exchange runs during ordinary certification.

The first message tests text alone. The next carries a UTF-8 note, 1,010,000 random bytes and a zero-length file. The engine splits the encrypted request into two parts at a test threshold of 1,000,000 bytes. The test wraps them together in one upload. The supervisor validates names, order, encoding and size before writing encrypted parts. Java opens them in temporary storage and encrypts the response before removing the working directory. Quilldrop checks the returned message, numbered filenames, order and every byte. It rejects mismatched request numbers and suppresses duplicate replies.

The test accepts up to 3,000,000 bytes per encrypted file download to accommodate nested encoding. Other HTTP responses retain their 2,000,000 byte limit. Only listing reads can repeat while artifacts become visible. No paid turn is automatically replayed. The test has no user file picker and does not claim Chrome-sized attachment limits.

### Live results for 0.5.68

Both models passed three consecutive final hosted tests each. A recorded mini panel test also passed. See the [startup investigation and budget](API-handoff.md) and [video](video/api.mp4). These checks use real encrypted samples and a Java echo receiver. API authentication still lacks independent receiver attestation.

### Historical live results for 0.5.67

See the [running handoff](API-handoff.md) for all ten trials. GPT-5.4 completed the final launcher. Mini passed a development build but both final launcher trials stopped before pairing.

The Linux test panel completed the four stages on GPT-5.4 and GPT-5.4 mini. The following numbers are from one successful run per model.

| Stage | GPT-5.4 input / output tokens | GPT-5.4 mini input / output tokens |
|---|---:|---:|
| Pair | 1,075 / 118 | 1,044 / 134 |
| Text | 849 / 68 | 881 / 82 |
| Text and three attachments | 862 / 67 | 891 / 79 |
| Signed end | 873 / 67 | 904 / 79 |

Both runs used Java 21.0.12.1 and writable tmpfs. The Java process ID remained the same within each run. All 1,010,055 bytes matched, signed cleanup passed, and OpenAI acknowledged deletion. System trust passed with a restricted-CA warning. No macOS GUI test was performed.

Some initial runs failed to retrieve setup artifacts even with bounded polling. Another stopped when the requested command did not match the recorded shell action. A GPT-5.4 attempt exceeded the original 2 MB reply limit. Each failed run stopped and requested deletion. The launcher now checks that the stage marker exists before the command completes. The client still requires the files and verifies the proof independently of any model text. File availability can vary. Treat a missing artifact as a failed session.

## Independent authentication

There is no documented signed measurement of the running receiver in the [container creation](https://developers.openai.com/api/reference/resources/containers/methods/create/) or [retrieval](https://developers.openai.com/api/reference/resources/containers/methods/retrieve/) contracts. This finding concerns public Responses hosted shell interfaces. It cannot rule out private offerings.

The [hosted shell guide](https://developers.openai.com/api/docs/guides/tools-shell/) documents `network_policy.domain_secrets` for allowlisted destinations. The runtime sees placeholders. An outbound proxy substitutes actual values for requests to the approved domain. This can authenticate an outbound request to a service you control. Java cannot use the raw value as a private signing key through that mechanism. Another process in the same container might also invoke the authorized service.
The separate [Agents API hosted environments](https://developers.openai.com/api/docs/guides/agents-api/environments/openai-hosted/) support ordinary `env` values readable by generated code. [Vault credentials](https://developers.openai.com/api/docs/guides/agents-api/tools/vaults/) keep raw values outside that sandbox and substitute placeholders for scoped API requests. Neither feature provides a receiver-only signing key. A [self-hosted environment](https://developers.openai.com/api/docs/guides/agents-api/environments/self-hosted/) could use an independently operated service, with additional infrastructure and trust requirements.

A future verifier would need independent evidence binding a fresh challenge, receiver public key and approved program to the specific execution environment. Simply signing any submitted fingerprint would trust whoever submitted it. A secret supplied through the same inspected API path would also share that path's risks. This build creates no external verifier and provisions no domain secret. Personal API transfers stay disabled.

## Desktop API preview

Open **Automatic → API** in the desktop app. The standalone QA demo shows the connection choices only.

1. Choose **Check certificate** to check TLS without sending a key. System trust is required. An amber warning means the restricted list did not verify the certificate. An inspection proxy may see the bearer token. Select Strict mode before authenticating if both checks must pass.
2. Paste an OpenAI project key into the masked field. **Show** reveals only the new draft. **Save securely** uses macOS Keychain or Linux Secret Service. Changing tabs discards the draft. The desktop never imports an environment key automatically.
3. Choose a model and **Test connection**. This checks model metadata using the saved key. It sends no prompt and creates no container. Model access does not guarantee shell permissions.
4. To test pairing, authorize at least USD 0.10 and choose **Connect**. This is an estimate for one 1 GB container and one Responses request limited to 1,024 output tokens and one tool call. Larger amounts do not enable additional turns. The amount resets to zero on use or leaving the tab. There is no automatic retry. Actual charges depend on provider pricing and usage. This control cannot impose a hard account spending limit.
5. **Forget key** removes the local entry and checks that it is gone. Revoke a compromised key separately in the OpenAI dashboard.

The desktop creates a fresh sender, uploads the bundled Java receiver, public invitation and temporary storage profile, then requests a single shell command. Rust reads the proof and fingerprint directly from the container file endpoints. It requests container deletion even on failure after receiving a valid container ID. The sender checks the proof locally and discards its keys. No existing chat or user attachment participates. The proof demonstrates key possession. Independent receiver identity remains unresolved, so full API transfers stay disabled.

The entry uses service `com.softwaresecurityconsultants.quilldrop.openai.v1` and account `desktop`. Only the draft crosses into native code on save. The read operation exposes a presence flag. Rust supplies the bearer header after verifying TLS. Never include real keys in screenshots, logs, project files or bug reports. Clearing a field cannot guarantee erasure from clipboard history or browser memory.

### Linux UI tests

After building the test tools, install Chromium, Node with Playwright, GNOME Keyring, secret-tool and dbus-run-session. Run from the source root with the Rust dependencies cached.

    bash tests/api/linux-ui.sh
    bash tests/api/linux-ui.sh --live gpt-5.4
    bash tests/api/linux-ui.sh --live gpt-5.4-mini

Each explicit live run needs OPENAI_API_KEY and can incur a charge. The test passes it through a private pipe to the UI driver. Chromium runs the assembled desktop HTML. A test bridge substitutes for Tauri IPC and dispatches API actions to the production Rust modules. The test uses a disposable GNOME keyring in shared memory with an isolated D-Bus session. Other desktop services use fixtures. The test does not exercise macOS or the packaged WebKit window.

The Linux UI runs for GPT-5.4 and GPT-5.4 mini both authenticated using the reopened keyring entry, verified a fresh Java proof, confirmed container deletion and confirmed key removal after reopening. System trust passed with a restricted-CA warning in the test environment. The live checks used the default warning policy.

## Separate multi-turn experiment

[Compare the message paths interactively](Message-flow.html) · [Connection strategies](Providers.md) · [Certificate trust](Certificate-trust.md)

## Which program sees the message?

Imagine sending the word ORCHID. HTTPS protects a connection until the receiving service or a trusted inspection proxy opens it. Quilldrop adds an encrypted file that stays sealed until the Java receiver opens it. Where Java runs determines who sees ORCHID.

| Path | Java runs | What crosses the network inside HTTPS |
|---|---|---|
| Manual or Chrome | Codex Cloud | Setup and transfer instructions, then encrypted files |
| Hosted API test | OpenAI hosted container | Setup, shell commands and encrypted test files. Java echoes the sample inside the container |
| Direct with API or CLI | Local Linux machine | The readable question and sample code go to the model service |
| Standalone CLI | No receiver | The readable prompt goes to the model service |
| Direct with local responder | Local Linux machine | No remote model request |

In the hosted test the model launches prescribed commands. Java generates the encrypted echo. The hosting environment can access the opened data. The result does not establish confidentiality from the host, protection against malicious shell commands or independent receiver identity.

## How the live test works

1. The sender creates disposable session keys. Only the invitation, public metadata, storage profile, receiver JAR and test supervisor enter the setup ZIP. The API key stays with the local API client.
2. HostedReceiver creates one 1 GB container and saves the returned ID privately. Every upload, shell call, file listing, download and deletion uses that ID. A model message cannot select a different container.
3. The sender uploads a short Bash setup script that extracts the validated upload path. The model invokes the script to launch the supervisor and Java in test pair mode. The supervisor keeps the same Java process and its input and output pipes alive. It waits up to 180 seconds between test turns.
4. The client lists container files using a limit of 100. It stops if more pages exist. Each requested file must have a unique exact path and matching container ID. The client fetches the original pairing JSON and fingerprint through separate file content requests. It ignores conversational text.
5. The local Quilldrop engine checks the proof against the invitation, validates the matching fingerprint, and verifies an encrypted echo. The same process accepts signed end. The client verifies the receipt before reporting cleanup. It also asks OpenAI to delete the container, including on failure.

The container ID is a routing and consistency check. The proof itself does not attest that ID. Both files share a writable workspace and API trust boundary. A substitute receiver could generate its own matching key and proof. The desktop continues to require the Codex Cloud challenge for real transfers. A future API strategy needs an independently trusted receiver identity before handling real user files.

## Reproduce

Run `bash tests/api/red-green.sh` after building the test tools to verify that seven deliberate regressions fail in temporary copies. The script never makes paid calls.

Use Node 22 or later, zip, unzip, a supported Java runtime and writable Linux tmpfs at /dev/shm. Run from the project root. The default checks are offline.

    node --test tests/api/session.test.js
    node tests/api/session.js

Build the test tools with `bash scripts/build.sh test`. For paid tests configure OPENAI_API_KEY privately. Check billing first. There is no automatic dollar limit in these commands.

    dist/qd-test api-http --check-tls
    node tests/api/session.js --live gpt-5.4
    bash tests/direct/run.sh api

The first command checks TLS without presenting a key. The second runs up to four model calls with a 1,024 output token limit each plus the container charge. The third runs the separate two-question Direct test using a local Java receiver. The native client verifies the system trust chain and checks the desktop’s restricted CA bundle on the same TLS connection. Strict mode blocks restricted CA mismatches. The runner also accepts QD_STRICT_TLS=1 to require both checks. Network timeouts do not trigger automatic retries.

## Earlier text-only live observations

| Final hosted run | Input tokens | Output tokens | Outcome |
|---|---:|---:|---|
| Pairing | 1,272 | 116 | Two original files downloaded and verified locally |
| Message | 843 | 65 | Same Java process and encrypted echo verified |
| End | 861 | 67 | Signed receipt, storage removal and sender key release verified |

OpenAI acknowledged deletion. Java 21.0.12.1 ran with writable tmpfs. A loopback HTTP server worked on port 3000. The environment lacked CODEX_THREAD_ID and the checked variables exposed no recognized private preview hostname. The live route passed system trust and triggered the restricted CA warning.

The sender rejected a deliberately mismatched container ID using live listing metadata. The wrong session and mismatched fingerprint also failed locally. No second container was accessed. The final listing held 19 files. An earlier attempt stopped at an incomplete listing before receipt verification. Another attempt failed the initial artifact check. Both containers were deleted. The final run used the larger listing limit and a JAR extraction fallback. The separate Direct API test passed exact code recall, lowercase recall, reply checks and signed cleanup.

References for [hosted shell](https://developers.openai.com/api/docs/guides/tools-shell/) and [container file content](https://developers.openai.com/api/reference/resources/containers/subresources/files/subresources/content/methods/retrieve/).

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
