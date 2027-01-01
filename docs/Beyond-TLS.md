# What stays encrypted after TLS ends?

**Quilldrop protects the journey, but the recipient still needs to read the message.**

Imagine an attachment service saves an exact copy of your upload. With ordinary HTTPS, the service can read the file once it terminates TLS. With Quilldrop, that copy is still encrypted. Someone with only that file would need the corresponding decryption key to read its contents.

## Follow one message

This diagram illustrates a possible route after pairing. OpenAI’s internal routing, storage and use of HTTP, TLS or mutual TLS between services are unknown.

```text
Your Mac
    │  Quilldrop encrypts the message and attachments.
    │  Browser sends the encrypted file over HTTPS.
    ▼
Public HTTPS endpoint
    │  The browser’s TLS connection ends here.
    │  🔒 The Quilldrop file stays encrypted.
    ▼
Possible gateways and load balancers
    │  🔒 Forwarding the file keeps its contents encrypted.
    ▼
Possible attachment storage
    │  🔒 A stored copy still requires the decryption key.
    ▼
Receiver execution environment
    │  The paired receiver decrypts and verifies the request.
    │  🔓 Message text and attachments are readable here.
    ▼
AI processing
       🔓 The model can read the text it receives.
```

## Who can read what?

| Where | Ordinary upload over HTTPS | Quilldrop upload over HTTPS |
|---|---|---|
| On the network to the HTTPS endpoint | TLS protects the transfer | TLS also carries an encrypted file |
| At TLS termination | The endpoint can read the uploaded content | The endpoint receives ciphertext |
| At an intermediate service or in storage | Protection depends on the service | A copy of the file alone remains encrypted |
| At the receiver | Readable | Readable after decryption |
| In model context and tool records | Supplied plaintext may be visible | Supplied plaintext may be visible |

**On the way back**, the answer starts as plaintext. The receiver signs and encrypts it before creating the download. Quilldrop verifies and decrypts the reply on your Mac. A tool record can contain the answer before encryption.

## Where the protection ends

- This assumes authentic pairing and uncompromised endpoints. Someone who substitutes the first keys or controls the receiver could read the exchange. The startup certificate check alone cannot authenticate the receiver.
- The public setup ZIP and introduction are outside this protection. Filenames, sizes, timing and routing details may be visible.
- Ending a session can remove the receiver’s working files. It cannot retract text already supplied to the model or establish that logs, snapshots or backups were erased.

## Related experiment

[Thread identity and the temporary HTTPS endpoint](Thread-Identity.md) explains the 21 lab tests and why a matching conversation URL cannot authorize pairing. The experiment runs separately from the desktop app.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
