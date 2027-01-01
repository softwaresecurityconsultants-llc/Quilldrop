# Thread identity and browser pairing

[Current steps and diagram](Browser-Verification.md). The 0.5.43 Mac field test succeeded with signed-in Chrome after the direct Node client returned HTTP 401. The current desktop opens the default browser for both requests and binds both receiver pairing artifacts into the signed response. It also verifies a separate signed acknowledgment. Neither the thread ID nor a same-channel key pin certifies OpenAI identity.

## Historical standalone lab

## What we tested

The UUID from the supplied /local/ URL matched CODEX_THREAD_ID in this execution environment. The workspace preview hostname contained a different identifier. Other environments may lack these variables or use different URL formats.

```text
Client                                             Temporary service
Read the expected ID from a trusted URL             Read CODEX_THREAD_ID
Generate a random 32-byte nonce  ───────────────►    Hash the thread ID
                                                   Sign the following fields
                                                   • lab protocol and hostname
                                                   • thread hash and nonce
                                                   • public key fingerprint
                                                   • issue time and 60-second expiry
Verify signature and fields      ◄───────────────    Return proof and public key
Check a trusted pin if available
Report correlation only                            No platform assertion
```

The lab uses its own temporary P-256 signing key as a stand-in for a receiver. It never uses a production pairing key. Only the nonce goes into the HTTPS request path. The response contains a deterministic hash of the thread ID, which can still link requests. Treat both the ID and the hash as public metadata. The service reads a process variable that software can set. No platform signature covers that variable.

## Evidence and limits

| Test | Result |
|---|---|
| Real environment variable and user-supplied URL, via loopback | Matched. The service signed a fresh response. |
| Second key pair with identical thread and expected host | Its self-presented signature also verified. The test used a local fixture, with no interception of live traffic. |
| Original fingerprint supplied independently | Rejected the second signer. If the expected pin came from the same untrusted source, the comparison lost that protection. |
| Changed response, wrong thread, wrong host, stale or repeated challenge | Rejected by the client. Each challenge object accepts one attempt. |
| Local HTTPS server with a generated test certificate | Production roots rejected it before any HTTP request. A separate test-only trust list containing just that certificate allowed the positive control. Redirects were refused. |
| Hosted owner-only HTTPS endpoint | Direct connection refused in this environment. A separate restricted-root request through the configured proxy rejected a self-signed chain. No authenticated hosted proof was received. This does not identify the origin server’s actual chain or prove an attack. |

The 21 tests cover the cases in the source. They are not an exhaustive security audit. Network and platform authorization remain independent prerequisites. Even a legitimate preview origin needs an independently established mapping to the intended conversation and key. A relay can forward a challenge to the real signer. A verifier must also compare the signed fingerprint to the exact key used by the real exchange.

## Certificate policy

The Rust lab uses the platform verifier for direct TLS. Restricted verification failures warn when the system accepts the connection. The lab does not import browser credentials. The desktop separately enforces its saved [certificate policy](Certificate-trust.md).

## What would change the decision?

An independent trusted issuer would need to vouch for the session key, conversation, nonce, origin and expiration. The client would have to know the issuer key independently and check that the paired key matches. A trusted out-of-band pin can establish key continuity without proving who owns this chat. Until then the result remains QD_BLOCKED for independent platform identity.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
