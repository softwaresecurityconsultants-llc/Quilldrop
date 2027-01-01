# "Quilldrop protects the journey, but the recipient still needs to read the message."

**Secure Codex chat with payload-level encryption.** Quilldrop is free and open source. It supports Codex Web through Chrome, with experimental support for the OpenAI Responses API.

**Want to build and run Quilldrop?** [Skip to the macOS quick start](#build-and-run-on-macos).

Your messages and attachments stay encrypted throughout their journey, even where HTTPS protection ends and begins again.

An initial protocol handshake takes place in clear text over HTTPS. Once paired, Quilldrop encrypts messages and attachments on your computer.

At the far end of the journey, after traversing the Internet, proxy servers, web servers and other intermediate infrastructure, code running in the AI agent’s workspace decrypts your messages and attachments. At this point, the model, tools and logs may have access to their contents. Replies are encrypted before making the return journey to your computer.

## Why use it if you already have HTTPS?

If you're using a corporate laptop, your organization may have installed its own trusted Certificate Authority (CA), allowing security gateways to decrypt, inspect and re-encrypt HTTPS traffic. This is a common practice in corporate environments and is often entirely intentional.

Even without corporate TLS inspection, your data may travel through multiple layers of infrastructure before reaching the AI agent.

HTTPS protects individual connections. Along the journey, TLS may terminate at a hardware appliance, security gateway or intermediary server. The next connection may use TLS again or transmit data in clear text across an internal network. Some of these systems may be operated by third parties.

Imagine sending a sensitive artifact, such as a confidential document, to an AI agent for review. Quilldrop encrypts the document before handing it to the browser. Even if the upload is cached, logged or stored along the way, those copies contain only the encrypted payload and any visible metadata.

Quilldrop encrypts messages and attachments **before they leave your computer**, helping protect their contents from exposure through:

- Browser caches, temporary files and upload buffers
- Browser extensions and outbound traffic monitoring systems
- Corporate proxies, firewalls and TLS inspection appliances
- Hardware load balancers, SSL offloaders and security gateways
- Reverse proxies, API gateways and content delivery networks (CDNs)
- Third-party infrastructure and managed cloud services
- Intermediate web and application server memory and processing buffers
- Unencrypted internal network connections between services
- Message queues, temporary storage and distributed caches
- Request and response logs, diagnostic traces and monitoring systems
- Upload storage, backups and replicated copies

**What Quilldrop cannot protect:** Software that captures your original content before encryption, a compromised receiving environment, or systems that access your content after decryption, including the AI model, tools and associated logs.

**What may remain visible:** Transfer instructions, outer filenames, approximate file sizes, timing and other metadata.

**Every additional system that handles readable data is another system you must trust. Quilldrop reduces that trust footprint.**

[Follow a message through each hop](docs/The-Journey.md)

## How it works

### 1. Establish a secure session

Before exchanging encrypted messages, Quilldrop and the receiving agent perform an initial handshake over HTTPS. During this exchange, they establish the cryptographic keys needed to protect subsequent communications.

### 2. Verify the receiver

Encryption alone cannot guarantee that you're communicating with the intended recipient. A man-in-the-middle (MiTM) could potentially substitute a different public key during the initial handshake.

Quilldrop performs additional verification using a separate communication path, depending on the connection method.

| Connection method | Additional verification |
|---|---|
| Codex Web (Chrome) | Retrieves pairing evidence through a private preview associated with the expected Codex thread. |
| OpenAI Responses API | Retrieves pairing evidence directly from the selected execution container, independently of the model's conversational response. |

These checks help detect inconsistencies during pairing and reduce reliance on information exchanged through the chat itself.

**An important security limitation:** Neither method currently provides independent cryptographic attestation of the receiving program's identity. Quilldrop displays **Receiver identity unconfirmed** when that assurance is unavailable.

[Pairing and verification](docs/Browser-Verification.md) · [Connection architecture](docs/Chat-strategies.svg)

## Build and run on macOS

Install Apple’s Command Line Tools (run `xcode-select --install` if needed), a full JDK (we recommend `brew install openjdk@21`) and Google Chrome for Automatic mode. The first build needs internet access. While this repository is private, use a GitHub account with access.

```bash
git clone https://github.com/softwaresecurityconsultants-llc/Quilldrop.git
cd Quilldrop
bash scripts/start.sh
```

Already have the source ZIP? Extract it, open Terminal in the project folder and run just the last command. The script builds the receiver and desktop app, then opens Quilldrop. No manual file restoration is required.

- **Test first** with `bash scripts/start.sh --certify`. To run the local checks alone, use `bash certify.sh`. Keychain prompts are possible.
- **Install for daily use** with `bash Install.command`. This installs or updates `~/Applications/Quilldrop.app` and opens it. The installer signs the app locally. This source build has no Apple Developer ID signature or Apple notarization.

**Linux** · TODO for the quick start. [Developer build](docs/Build.md)

**Windows** · TODO. No supported native installer yet.

[Build details and troubleshooting](docs/Build.md) · [Connection methods](docs/Methods.md)

### Start your first encrypted conversation

1. Launch Quilldrop.
2. Select **Automatic → Chrome**.
3. Complete the handshake with your Codex Cloud workspace.
4. Type a message or drag and drop a sample document into Quilldrop.
5. Press **Send** and receive your encrypted reply.
6. Select **End Session** when finished.

[Step-by-step walkthrough](docs/Automatic.md)

### OpenAI Responses API (Experimental)

Interactive API chat supports encrypted messages, follow-up conversations and file transfers through a separate test launcher. The desktop API tab currently provides a setup and pairing check.

Use non-sensitive test data. API tool transcripts and HTTPS responses may contain readable content after decryption.

[API setup](docs/API.md) · [Live test results](docs/API-handoff.md)

## Documentation

Want to know what happens under the hood? Explore the architecture, security model, cryptographic protocol and implementation details.

| Topic | Documentation |
|---|---|
| Getting started | [Connection methods and build instructions](docs/Methods.md) |
| Chrome integration | [Automatic transfers](docs/Automatic.md) |
| OpenAI Responses API | [Experimental API integration](docs/API.md) |
| Data protection | [The journey of a message](docs/The-Journey.md) |
| Security boundaries | [Where decryption happens](docs/Where-decryption-happens.md) |
| Receiver verification | [Pairing and verification](docs/Browser-Verification.md) |
| Certificate validation | [Certificate trust](docs/Certificate-trust.md) |
| Cryptographic protocol | [Receiver protocol specification](protocol/receivers/01-java21/Protocol.txt) |
| Software architecture | [Connection strategy class diagram](docs/Chat-strategies.svg) |
| Testing | [API test results](docs/API-handoff.md) |
| Distribution | [Signing and packaging](docs/Publishing.md) |

[Browse all documentation](docs/)

## Security

Found a potential vulnerability? Please report it privately.

[Security policy and vulnerability reporting](SECURITY.md)

## Acknowledgments

OpenAI Codex assisted with Quilldrop development, testing and documentation.

## License

Quilldrop is released under the [MIT License](LICENSE).

You are free to use, modify and redistribute Quilldrop, including commercially, provided you retain the required copyright and license notices.

Copyright © 2026 [Software Security Consultants, LLC.](https://www.softwaresecurityconsultants.com)

[Third-party notices](docs/Redistribution.md) · [Signing and distribution](docs/Publishing.md)

## Quilldrop on screen

![Automatic mode with Chrome selected and the five setup steps](docs/Desktop.svg)

*Illustration of the Chrome setup screen. The API tab is experimental.*

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
