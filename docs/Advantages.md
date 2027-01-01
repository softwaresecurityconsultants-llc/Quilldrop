# Quilldrop protects the journey, but the recipient still needs to read the message.

**Quilldrop reduces how many systems you have to trust with readable messages and attachments.** Once you pair with the intended receiver, Quilldrop encrypts each message on your computer before uploading it. The file stays encrypted until the Java receiver opens it. Java also encrypts the reply before sending it back.

## Why encrypt a file when the connection already uses HTTPS?

Imagine sending a document containing the word **ORCHID**. HTTPS protects the upload on the network. When a service ends that HTTPS connection, it can read the upload. With Quilldrop, the upload is still an encrypted file. If a cache saves that file, someone who later opens the cached copy without the session keys cannot read ORCHID.

You don’t need to know how many systems handle the file along the way. The important question is **where does the file become readable?**

## When TLS ends and starts again

A single upload can travel over several separate connections. A gateway might terminate TLS, inspect the request and establish a fresh TLS connection to the next service. That service might repeat the process or forward the request over an internal link without TLS. This is a hypothetical route.

| Hop | Connection | What happens to the document |
|---|---|---|
| Your computer → gateway | TLS | Quilldrop has already encrypted the document. |
| Gateway → application server | New TLS connection | The gateway removes the first TLS layer. The document remains encrypted. |
| Application server → internal queue | No TLS in this example | Someone observing the link can copy the encrypted file and see exposed metadata. The file contents stay encrypted. |
| Queue → receiving workspace | New TLS connection | The Java receiver opens the document using its session keys. This is where ORCHID becomes readable. |

The same principle applies to encrypted replies. Each connection has its own protection, while the file keeps its encryption across the entire route. Keep HTTPS enabled. File encryption alone cannot protect exposed headers, credentials or routing information on an unencrypted link.

## Where this can help

The following systems may handle encrypted files. As long as they have no access to the keys or readable copies, the contents stay protected.

- **Reverse proxies and load balancers** that route uploads between services.
- **TLS inspection gateways** that open an HTTPS connection and forward traffic over another connection.
- **Intermediate application servers** that process or forward requests.
- **Upload storage and caches** that keep temporary or longer-lived copies.
- **Request and response logs** that capture the encrypted file in either direction.
- **Message queues** that hold transfers while they wait for delivery.
- **Backups** that preserve copies of encrypted uploads or replies.

These are examples of places a file might pass through. They don’t describe a confirmed route through any particular provider.

## What else does Quilldrop check?

- **Message integrity.** Quilldrop checks signatures and rejects altered messages.
- **Reply matching.** It checks that a reply belongs to the current session and matches a request. A duplicate cannot count as a new answer.
- **Session closure.** A signed cleanup receipt lets Quilldrop verify that the paired receiver reported cleanup for this session. Copies kept elsewhere have their own lifetimes.

## What stays visible?

The initial introduction and setup ZIP are readable. Public keys, transfer instructions, outer filenames, approximate sizes and timing can also be visible. Keep sensitive details out of setup instructions and ordinary chat text.

Once Java decrypts a message, the receiving environment can read it. The model and tools can read whatever is passed to them. Quilldrop cannot control logs created after decryption, prevent screenshots or prove that every copy was erased.

## Why the receiver’s location matters

- **Codex Web with Manual or Chrome transfer.** Java runs in the cloud workspace. Encrypted files travel through the upload and download services.
- **Hosted API experiment.** Java opened an encrypted sample in an OpenAI container and returned an encrypted echo. The test verified possession of the session keys. The container ID alone cannot establish who controls the receiver, so production API pairing remains disabled.
- **Direct tests with CLI or API.** Java opens the sample locally. The model service receives the readable question over HTTPS. The extra file encryption ends before that network trip.
- **Standalone CLI check.** This path sends the test prompt directly and uses no Quilldrop pairing.

**Verify the receiver before sending sensitive information.** If someone substitutes their own receiver during setup, they could receive and open messages intended for you. A TLS warning deserves attention even when the files themselves are encrypted.

[Follow a message step by step](Message-flow.html) · [Read the live API results](API.md) · [Understand certificate warnings](Certificate-trust.md)

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
