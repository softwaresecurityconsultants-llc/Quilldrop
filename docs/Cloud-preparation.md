# Prepare Codex Cloud for Quilldrop

Use a dedicated Linux environment if you regularly pair new chats. This moves dependency installation out of the wait for `QD_CONNECT`. If Java and ZIP support already work, setup may take just as long. Browser sign-in, approvals and verification can still take time.

## Install script

In environment setup, add a trusted Quilldrop checkout. Review [the preparation script](../scripts/cloud/prepare.sh) at the revision you plan to use. Under **Scripts → Install script**, add the following line, adjusting the checkout path if needed. Keep any existing setup commands.

```bash
bash /workspace/Quilldrop/scripts/cloud/prepare.sh --check
```

For a Debian or Ubuntu setup where you want missing dependencies installed, replace `--check` with `--install`. This allows an APT index update and installation of the default headless JDK and/or unzip when needed. It requires root or noninteractive sudo and package network access. If an older Java still comes first on PATH, select a Java 11+ JDK and check again. The helper runs a temporary Java source probe and removes it on exit.

## Start skill

Add this guidance to **Scripts → Start skill** for a dedicated pairing environment.

> Only when the user requests Quilldrop pairing, follow the current invitation. If it has not arrived, wait for the user. Do not install packages during pairing. Use the prepared Java runtime and ZIP tools. Check the actual chat capabilities and verify the current package, signatures and pins before running any supplied code. Review the verified receiver source. Follow its README.txt and Protocol.txt, including the exact receiver readiness check, private preview and thread checks. Leave occupied port 3000 alone. Never reuse a receiver or connection line from another chat. Keep the verified receiver terminal open through signed cleanup. Report the requested result or the first blocker without repeating successful work. Respect approval prompts and never expose secrets.

Save the environment for future chats. Start a fresh chat there and [pair manually](Browser-Verification.md#pair-a-new-chat-manually). The install probe cannot establish receiver readiness. Each invitation still needs its own verification and browser handshake.

## Measure the difference

Compare several fresh chats with and without preparation on the same machine and browser. Measure from sending the introduction and ZIP to receiving the first valid `QD_CONNECT`. Record approval and sign-in delays separately. Keep only timings and status codes. Never include chat addresses, invitations or connection lines in reports.

<!-- SPDX-License-Identifier: MIT -->
