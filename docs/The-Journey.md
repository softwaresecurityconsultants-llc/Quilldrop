# Quilldrop protects the journey, but the recipient still needs to read the message.

This is payload-level encryption for the journey. It does not provide end-to-end privacy from the AI service.

Quilldrop provides encrypted file exchange with verified replies. Anyone who can read or copy the exchanged files without the keys still faces an encryption boundary. This matters for downloaded files, stored uploads and intermediaries that can inspect HTTPS traffic. Ordinary HTTPS already protects against passive network observers.

If your main concern is the AI provider seeing or retaining plaintext, Quilldrop does not solve that. The recipient needs to process the content. A complete record of tool inputs and results could reveal both sides of the conversation.

In experimental API Chat, tool commands and results may travel in an HTTPS response outside the encrypted reply file. A TLS inspection gateway can see those fields and potentially the API key. Use non-sensitive samples. See [API limitations](API.md).

## Where protection applies

| Stage | What someone with access can see |
|---|---|
| Mac before sending | Plaintext in the app, original files and anything copied to the clipboard |
| Public setup | Code, public keys, introduction, fingerprints and session metadata |
| Encrypted requests and replies | ✅ Message and attachment contents require keys. Filenames, sizes, sequence numbers and timing remain visible. |
| Receiver process | Decrypted messages in memory and attachments staged in a private temporary directory |
| AI and its tools | ❌ The verified request reaches the model in plaintext. Answers enter the tool before encryption. |
| Saved exports | ❌ A file saved from the local conversation is a readable copy. |
| After cleanup | A signed receipt reports a directory check. Conversation context, tool records, downloads, backups and other copies may remain. |

## The first exchange

A valid reply proves that a holder of the paired signing key signed the message. If an intermediary can replace both sides of the initial exchange, a clean desktop can still accept a substituted key. Compare full fingerprints over an independent trusted channel or use preconfigured trust. A short chat label helps find the right window and offers no authentication.

Platform logs may retain decrypted messages. For material that must stay private from a processing service, keep the processing on a device you control.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
