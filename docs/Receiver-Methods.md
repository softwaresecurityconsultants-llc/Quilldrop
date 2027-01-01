# Codex Cloud receiver and trust

Quilldrop uses the original Java receiver source. The remote Linux workspace needs Java 11+ source-file execution, a real CODEX_THREAD_ID, a private authenticated preview on port 3000, persistent terminal input, uploads, downloads and writable tmpfs. No standalone javac, Node bridge or third-party JAR is required. The optional single paste uses the RFC 1924 Base85 alphabet. See the [phase contract](../protocol/ai/api/codex/README.md) and [manual pairing](Browser-Verification.md).

After verification and review, run java Receiver.java check in the verified directory. Require QD_READY_1 and all additional workspace checks before starting the bridge per README.txt. The JDK HTTP server closes after a signed acknowledgment or ten minutes. The receiver continues in the same JVM until a verified end, terminal closure or process termination.

## Signed ZIP and optional single paste

The default is an introduction and one ZIP. Mac verification information travels in the introduction. The optional one-paste version contains English instructions, a public fingerprint, length, SHA-256, Mac verification details when applicable and the printable Base85 representation of a ZIP. Both options carry the same ZIP. Compression uses DEFLATE where available and useful. Encoding and compression are public. Never place secrets in prompt overrides. The browser demo checks a digest and uses a signed invitation. It lacks the separate Mac archive signature.

The Mac reuses a P-256 invitation signing identity in Keychain. This is separate from installer code signing. The introduction specifies the exact ZIP filename and verification format. The receiving agent must independently implement and run the checks before opening the same bytes. The desktop cannot enforce or attest to that remote step. Stop on any failure. Use the public point, archive digest and signature from the same introduction. There is no separate verification attachment. For a stronger trust boundary use an independently trusted copy of scripts/verify_setup.sh and configure QUILLDROP_MAC_PUBLIC independently. A simultaneous replacement of the verifier, key, prompt and ZIP can otherwise defeat first-contact authentication.

The desktop can require a separately trusted receiver authority via Trust/Receiver.pub under the app data directory. A configured pin requires a fresh service signature binding the session and both fingerprints. The stock receiver does not provide an independent authority. Ordinary chat sessions show Receiver unconfirmed. Receiving connection information through one channel establishes consistency only. A changed pin or missing required attestation stops pairing.

## Exchange and end

QD2 uses separate P-256 signing and 3072-bit RSA encryption keys at each end. The fixed message format uses an ES256 signature inside RSA-OAEP-256 and AES-256-GCM encryption. Protected messages bind session ID and directional fingerprints. Binary requests use a new random AES key per batch, indexed nonces and a signed encrypted manifest of ciphertext digests.

Send up to 20 input files totaling 639,600,000 bytes, with up to 20 transport parts of 32,000,000 bytes each. Chat providers may impose smaller limits. Keep original filenames. Text messages use .asc and multipart uploads use .qdb. A receiver can accept out-of-order sequences, checks conflicting reuse and supports exact retries. Replies can contain eight files totaling 5 MiB. Treat all received files as untrusted.

Session private keys live in process memory. Request attachments are staged as readable files in an owner-only tmpfs directory. Message text passes through memory and the tool interface. Temporary storage can swap. The seven-day validity check limits new exchanges. It does not delete keys. There is no idle timer. A host can terminate a process independently.

Send the signed encrypted end request while the original receiver is available. It checks its directory is absent before signing the encrypted receipt and exiting. The agent is asked to remove only authorized scratch copies it created for this exchange, preserving originals and deliverables. The receipt covers the directory check alone. An app quit, missing process, unsigned status or local exit cannot establish remote cleanup. Pending late replies may still need local keys after a receipt. New Chat discards local history. Save wanted attachments first.

## Extracted setup cleanup in 0.5.49

Extract the verified package into a new private directory with a writable parent. Keep the original upload and all user inputs outside that directory. Start the bridge from the extracted directory. It creates a separate owner-only folder named `Quilldrop-<fingerprint prefix>-files` beside it. If the output folder already exists, setup stops to avoid mixing sessions.

Encrypted replies and the signed encrypted cleanup receipt are written there directly. Their paths stay the same after session end. The supplied end request must pass receiver verification. The receiver checks temporary storage removal and writes the receipt before attempting setup cleanup and exiting. Ordinary input closure, a failed request or quitting the Mac app cannot trigger this step.

The bridge checks file identity, change time and content for the known setup files and generated pairing files. It skips changed files, links and unexpected entries. It removes the directory only when empty. If a file remains, the bridge may report incomplete setup cleanup. Keep the encrypted receipt in either case. Its scope is the temporary session directory. It cannot attest to this later step or erase conversation history. This mechanism assumes an isolated workspace with no hostile concurrent writers.

The update applies to fresh bridge sessions. A receiver started directly without the bridge retains its original output and cleanup behavior.

From a trusted checkout, run `bash scripts/verify_setup.sh ZIP DIGEST PUBLIC SIGNATURE` with the four values supplied in the introduction. The Rust verifier checks the signature, manifest paths, CRCs and invitation key before writing into a fresh private directory under the calling directory. Without an independent QUILLDROP_MAC_PUBLIC pin, a valid signature establishes only that the supplied key signed this archive.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->

## Setup verification and recovery

The introduction includes a Java decoder for the 65-byte uncompressed P-256 point. Never treat those bytes as a DER wrapper. Verify the digest and signature before opening the archive. Validate the pin when configured, invitation identity, session fingerprint and member safety before extraction. Read README.txt and review Receiver.java before executing it. Stop if the review cannot be completed.

Only a demonstrated local implementation or compilation mistake or a transient tool error before extraction qualifies for automatic recovery. Restart all checks with identical inputs. Allow at most two retries total and at most one transient retry. A failed check, malformed input or uncertain diagnosis always stops the attempt. The desktop cannot enforce the remote agent's retry count.
