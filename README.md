# "Quilldrop protects the journey, but the recipient still needs to read the message."

**Secure Codex chat with payload-level encryption.** Quilldrop is free and open source. It supports Codex Web through Chrome, with experimental support for the OpenAI Responses API.

**Want to build and run Quilldrop?** Jump to the [macOS](#build-and-run-on-macos) or [Linux](#build-and-run-on-linux) quick start.

**Help improve Quilldrop.** Did setup fail? Was a step confusing? Do you disagree with a design choice? [Open an issue](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/new/choose) and tell us what you expected and what happened. Small fixes and documentation improvements are welcome. Please [report security vulnerabilities privately](https://github.com/softwaresecurityconsultants-llc/Quilldrop/security/advisories/new).

In Codex Web, the introduction and setup files travel over HTTPS before Quilldrop’s message encryption begins. After pairing, Quilldrop encrypts your messages and attachments on your computer. Copies of that payload stay encrypted across proxies, caches and servers, even when one HTTPS connection ends and another begins.

Code in the agent’s cloud workspace opens the payload and encrypts the reply file. The model and its tools can read the contents, and logs may retain them after cleanup. Pairing checks consistency. Neither mode independently proves the receiving program’s identity.

**Use Quilldrop as a secure channel alongside chat.** Keep using Codex chat for questions, images, videos and diffs. For sensitive text or files, first confirm the receiver’s identity independently and make sure you trust the workspace. If identity is unconfirmed, stick to non-sensitive samples. Compose the message in Quilldrop and send the encrypted file in the paired chat. You can switch back to ordinary chat at any time. Anything you paste there in plain text is outside Quilldrop’s protection.

**Experimental API Chat** can also return readable tool output outside the encrypted file. A gateway that inspects HTTPS could see that output and your API key. Use [non-sensitive samples](docs/API.md) only.

## See Quilldrop in Action

See how Quilldrop protects messages and attachments across the network, including where HTTPS connections end and begin again.

### Codex Web through Chrome

**[▶ Watch Manual pairing from setup to End Session (4:33)](https://www.softwaresecurityconsultants.com/quilldrop/index.html)**

Follow a live Codex Cloud session in Chrome and Quilldrop. Watch how to send the setup ZIP, use the `QD_CONNECT` reply, exchange an encrypted message and verify the cleanup receipt. Private details are masked.

[![Quilldrop Chrome setup](https://github.com/softwaresecurityconsultants-llc/Quilldrop/releases/download/v0.5.71/Chrome-setup.png)](https://www.softwaresecurityconsultants.com/quilldrop/chrome.html)

**[▶ Watch the Chrome demonstration (1:14)](https://www.softwaresecurityconsultants.com/quilldrop/chrome.html)**

### OpenAI Responses API (Experimental)

[![Quilldrop API Chat demonstration](https://github.com/softwaresecurityconsultants-llc/Quilldrop/releases/download/v0.5.71/API-local-echo.png)](https://www.softwaresecurityconsultants.com/quilldrop/api.html)

**[▶ Watch the API Chat demonstration (1:08)](https://www.softwaresecurityconsultants.com/quilldrop/api.html)**

> The 1:14 Chrome and 1:08 API walkthroughs use non-sensitive sample data and a local receiver. The network diagrams illustrate a possible HTTPS route. Those two demos run without a hosted AI service.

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

**An important security limitation:** Neither method currently provides independent cryptographic attestation of the receiving program's identity. If Quilldrop reports an unconfirmed identity, treat the receiving environment as unverified. A successful exchange alone cannot rule out an active intermediary.

[Pairing and verification](docs/Browser-Verification.md) · [Connection architecture](docs/Chat-strategies.svg)

## Build and run on macOS

Use a writable folder under your home directory. The first build downloads Rust and Cargo dependencies and can take several minutes. Leave Terminal open until Quilldrop opens.

1. Run `xcode-select -p`. If it fails, run `xcode-select --install` and finish Apple’s installation before cloning.
2. Use a full JDK 11 or newer. We recommend JDK 21. The [prerequisite installer](#if-startup-reports-missing-tools) can install it with [Homebrew](https://brew.sh/).
3. Install Google Chrome for Automatic mode and browser tests. Manual mode can run without Chrome.

For a fresh checkout, open Terminal and run

```bash
git clone https://github.com/softwaresecurityconsultants-llc/Quilldrop.git
cd Quilldrop
bash scripts/start.sh
```

Already have a checkout or extracted source ZIP? Open Terminal in the folder containing `Cargo.toml` and run just `bash scripts/start.sh`. If a check fails, follow [the recovery steps below](#if-startup-reports-missing-tools).

- **Test first** with `bash scripts/start.sh --certify`. To run the local checks alone, use `bash certify.sh`. Keychain prompts are possible.
- **Install for daily use** with `bash Install.command`. This installs or updates `~/Applications/Quilldrop.app` and opens it. The installer signs the app locally. This source build has no Apple Developer ID signature or Apple notarization.

## Build and run on Linux

Use a Debian or Ubuntu desktop with an unlocked Secret Service keyring. The first build needs internet access. If you already have the source, run just the last command from the folder containing `Cargo.toml`.

```bash
git clone https://github.com/softwaresecurityconsultants-llc/Quilldrop.git
cd Quilldrop
bash scripts/start.sh
```

See [Linux build options](docs/Build.md#linux-desktop) for a release build. The current `Install.command` is macOS-only.

### If startup reports missing tools

On macOS or Linux, stay in the Quilldrop folder. To see the detected Java versions and missing dependencies without installing anything, run `bash scripts/start.sh --check`.

**1. Install missing prerequisites.** Review the prompts before approving installation.

```bash
bash scripts/start.sh --install-deps
```

- **macOS** uses Apple’s installer and an existing Homebrew installation. If Apple’s installer opens, finish it and repeat the command. If `JAVA_HOME` points to an old JDK, run `unset JAVA_HOME` in this Terminal to allow automatic detection. You can also install a full JDK manually.
- **Linux** lists missing apt packages and may request your sudo password. It skips packages that already pass the checks. For automatic package installation during a build, use `QD_INSTALL_DEPS=1 bash scripts/start.sh`.

**2. Start Quilldrop again** once the checks pass. Use the same command for later launches.

```bash
bash scripts/start.sh
```

The desktop embeds the original `Receiver.java`. The receiving Linux environment runs the reviewed source with Java 11 or newer. No receiver JAR is built or sent.

**Windows** · TODO. No supported native installer yet.

[Build details and troubleshooting](docs/Build.md) · [Connection methods](docs/Methods.md)

### Start your first encrypted conversation

Quilldrop opens in **Manual** mode. Use a non-sensitive test message first. Keep Quilldrop and a new Codex Cloud chat open side by side.

**First, check the workspace.** Choose **Copy test question** under **Check this workspace** and send it alone in Codex Cloud. Wait for the reply and paste the full status line into Quilldrop. If you get `QD_BLOCKED_1`, fix the reported problem and repeat the check. Once you get `QD_READY_1`, Quilldrop reveals the introduction and ZIP. Continue in the same chat. Each new Manual invitation needs its own check. A ready reply does not verify receiver identity.

1. Choose **Copy introduction**. Paste it into the chat, drag the ZIP from Quilldrop into **the same message**, then send. Review any requested permissions before approving them. Wait for the agent to verify the ZIP before it extracts anything or runs `Receiver.java`. Stop if verification fails.
2. After you drag the ZIP, Quilldrop opens **Connect** automatically. Make sure you pressed **Send** in the chat. If you still see **Invite**, choose **Connect**. Copy the conversation URL from the address bar of that chat. When the reply arrives, copy the entire line beginning with `QD_CONNECT`. Paste both into Quilldrop in either order.
3. Choose **Open in browser**. Use the same OpenAI account and workspace. Allow both verification downloads and leave them in Downloads. If you see **Check warnings**, read each warning. Without an independent receiver pin, identity remains unconfirmed even if you choose **Continue**. Stop if verification fails or you are unsure.
4. Type a short message in Quilldrop and press **Enter** to prepare it. Drag the encrypted row into the paired chat, paste the copied instructions and send. Save the reply file in Downloads so Quilldrop can verify and display it.
5. Choose **End Session → Careful · Prepare end request**. Send the encrypted end request, save the signed reply in Downloads and wait for **Signed receipt verified**. Save attachments and collect outstanding replies before choosing **New Chat**. The receiver reports removing its session directory. The receipt does not cover chat history, downloads or logs. [When to close the chat and how to read the optional report](docs/testing/session-lifecycle.md#ending-a-manual-session).

[Watch the Manual walkthrough](https://www.softwaresecurityconsultants.com/quilldrop/index.html) · [Try experimental Automatic transfers with Chrome](docs/Automatic.md)

[Read the simulated Manual pairing review](docs/testing/quilldrop-manual-review.md)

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

### Issue management

See [Issue management](docs/Issue-Management.md) for public bug reports, feature requests and the optional maintainer publishing tool.
