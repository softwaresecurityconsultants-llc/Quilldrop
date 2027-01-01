# Two independent trust decisions

**Quilldrop protects the journey, but the recipient still needs to read the message.**

The desktop requires a signed browser challenge. The independent GitHub lab is disabled in the desktop. Anyone who controls the receiving process can access decrypted content. A complete tool record can contain both sides of the exchange.

[Try the four pairing scenarios](Trust-Walkthrough.html) in a local browser. The diagram describes the optional workload design. It does not describe ordinary ChatGPT pairing.

![The substituted key X cannot satisfy a token for R](Key-substitution.png)

| Question | Evidence | Limit |
|---|---|---|
| 🔒 Did the challenge pass? | System TLS and selected policy and signed thread binding | The browser uses its own route. The supplied pin is not independent. |
| ✅ Did the receiver possess the session keys? | Signed encrypted QD2 proof and corresponding fingerprint | A substitute can present its own pair on first contact |
| ✅ Was a separate authority required? | Local receiver pin, or a configured headless provider | Only if configured before pairing |
| ❌ Does this identify a specific ChatGPT conversation? | Neither a TLS certificate nor a GitHub job identifies a particular chat | No provider here authenticates that relationship |
| ❌ Does cleanup erase context or logs? | A signed receipt covers the receiver's directory check | Tool records, copies, history and backups may remain |

## Who sends what

1. The client generates session keys and a random invitation ID. The Mac signs the setup. The receiver checks the setup and invitation. Authenticating the Mac requires an independently known Mac key.
2. A receiver generates its own temporary keys and proves possession. An intermediary could substitute a new receiver and return a matching proof and fingerprint file. Both files travel through one channel.
3. With independent trust configured, the client requires additional evidence. In the lab, a reviewed workflow launches its own receiver. The job computes a digest of a fixed protocol label, invitation ID, method and both key fingerprints. It asks GitHub for an OpenID Connect token with that digest in the audience.
4. GitHub signs the audience and job identity. The lab includes this token in the pairing JSON. The client verifies the issuer's signature, time window, job policy and a digest it calculates independently. Changing either endpoint, method or session breaks the match. Forwarding everything unchanged gives an intermediary no session key.
5. If all required checks pass, matching the second file activates the session. A missing proof, unknown key, wrong pin or expired decision cannot enable a fallback.

This design assumes a trustworthy client, approved workflow, issuer, credential handling and key distribution. The issuer accepts a job-selected audience. A job that signs arbitrary submitted fingerprints would destroy the binding. An attacker able to impersonate the issuer's signing-key endpoint could supply their own keys. The lab uses Node HTTPS trust for GitHub separately from the Chrome policy. Never rely on a compromised issuer path. A relay can still block delivery and see metadata. Neither the provider nor a passkey establishes what a recipient will do with plaintext.

## TrustProvider for engine hosts

The engine checks QD2 possession first. Without a pin or extra provider the receiver remains unconfirmed. A configured pin always runs before a host-supplied provider. Both must succeed. The desktop continues using its local Trust/Receiver.pub and has no remote provider enabled. The stock receivers cannot supply an independent pin attestation themselves.

The headless host can pass a trusted object implementing async verify(context) to createSession as trustProvider. Its input has id, method, sender and receiver fingerprints, plus optional untrusted attestation and external fields. No private keys or message bodies are supplied by the engine. Validate all evidence. Return {verified: true, expires: integerUnixSeconds} within the next 900 seconds. Throw on failure, set I/O timeouts and never use an issuer URL from an upload. The earliest expiry applies when the second file arrives. This is admission control. It does not continuously revalidate active sessions. The legacy requiresPin flag specifically describes the pin.

## GitHub Actions lab

The [browser adapter](../providers/trust/github/provider.js) verifies RS256 signatures with Web Crypto and enforces issuer, audience, time, workflow, repository, branch, runner and commit constraints. The desktop leaves this experiment disabled. Workload evidence cannot prove hardware identity.

Run `bash certify.sh --actions` for offline signing, substitution and service-outage tests. The Linux integration can additionally exercise this provider with `QD_ACTIONS_TEST=fixture cargo run --locked -p quilldrop-publish --features qa --bin qd-test -- integration`. Select a browser via QD_CHROME. Set up the normal Linux dependencies first.

The [optional manual workflow](../providers/trust/github/workflow.yml.example) requests a real token only for its own locally generated receiver. Review the entire source and use only a trusted, isolated checkout before enabling that job. It requests read access to source and permission to mint an ID token. No token artifact is published. The self-test takes policy values from the runner. An independent verifier must provision its trust policy separately. Use the `actions-discovery` command of qd-test to check public issuer metadata and keys separately.

## Related experiment

[Thread identity and the temporary HTTPS endpoint](Thread-Identity.md) explains the 21 lab tests and why a matching conversation URL cannot authorize pairing. The experiment runs separately from the desktop app.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
