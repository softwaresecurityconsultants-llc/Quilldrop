# Quilldrop security policy

## Report a vulnerability privately

Use [GitHub’s private vulnerability reporting form](https://github.com/softwaresecurityconsultants-llc/Quilldrop/security/advisories/new) to contact the Quilldrop maintainers at Software Security Consultants, LLC.

If the form is unavailable, ask a maintainer for a private reporting channel. If you need to make that request publicly, share only the request. Keep vulnerability details out of public issues, discussions and pull requests.

## What to include

- The Quilldrop version or commit, operating system and connection mode.
- What you expected, what happened and who could be affected.
- The shortest steps that reproduce the issue with a sample message or file.
- Any relevant warnings or error messages, with sensitive details removed.

**Use synthetic data.** Omit API keys, signing keys, session cookies, recovery codes, private links and real conversations or attachments. Check screenshots, logs and tool transcripts for readable content before sharing them.

## What to report

We welcome reports about pairing, certificate validation, key storage, message and attachment handling, and session cleanup. Examples include an unexpected receiver being accepted without warning, a modified attachment passing verification or a temporary file retaining readable content after cleanup.

Quilldrop encrypts payloads before transfer. The receiving workspace decrypts them for the AI agent. The model, tools and logs may have access to that content. Neither Chrome nor the experimental API independently verifies the identity of the receiving program. Please report any behavior that contradicts the documented protections or hides these limitations.

[Receiver verification](docs/Browser-Verification.md) · [Where decryption happens](docs/Where-decryption-happens.md)

## Coordinated disclosure

Test only with accounts, workspaces and data you have permission to use. If you encounter someone else’s data, stop testing and report the circumstances without copying the data. Please give the maintainers time to investigate and coordinate disclosure before publishing details.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
