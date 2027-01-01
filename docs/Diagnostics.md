# Diagnostic downloads v1

In Automatic, expand **Diagnostics** and select **Prepare SSC report**. Describe the exact steps, expected result and what happened. Check the preview before consenting. You can separately include available prepared messages, submitted prompts and matched replies. They may contain private information. Keep passwords, tokens and private keys out of notes and messages. Close to cancel. Changing the report clears consent.

Quilldrop writes an encrypted .jwe file to Downloads. It does not contact support. Share only that file through your chosen support channel. The recipient can read everything in the preview. No verified public key means the save button remains disabled. Only the publisher can configure a recipient. This source template has none.

Reports include the app version, OS version and architecture when available, language, viewport, browser product, profile type, route type and browser rules revision when known. They include recent step timings, repeated poll counts, transfer counts, inbox health and available check results. The timeline is bounded to 500 recent events. Reports over 4 MiB are rejected. The optional transcript can include a prepared message that was never delivered. A report cannot prove delivery or reproduce all remote conditions.

Quilldrop samples the number, visibility and structure of selected controls on eligible chat pages. It skips recognized sign-in forms. It does not include raw HTML, typed values, arbitrary attributes, browsing history, screenshots, browser cookies, attachment bytes or browser profiles in this structural sample.

The build accepts only a public RSA-3072 modulus and its SHA-256 fingerprint in tests/fixtures/diagnostics/recipient.json. The compact JWE uses RSA-OAEP-256, a new AES-256-GCM key and a fresh 96-bit IV per report. The protected header identifies qd-diagnostics-v1 and the recipient. The customer build contains no diagnostics private key or decryption program. The fingerprint checks consistency. Use a trusted release to establish the publisher identity. Anyone with the public key can create a report.

When available, the preview also includes the agent-reported CODEX_VERSION and CODEX_PRIMARY_RUNTIME_BUNDLE_VERSION. Unknown values are null. Quilldrop does not collect the complete environment. The version hints do not identify a specific Cloud interface release.

## Retention and file locations

The desktop does not maintain a rolling text log. It updates the Automatic timeline in memory on the UI thread, combining repeated polls and retaining at most 500 events. The separate drag report keeps 25 entries. These are entry limits, so memory use varies with message length. Clear the Automatic timeline from Diagnostics. Closing the application releases those in-memory histories. A saved project or a previously exported file has its own lifetime.

Report encryption and the save request run asynchronously after consent. The unencrypted report can be at most 4 MiB. The resulting `Quilldrop-Diagnostics-<uuid>.jwe` goes into Downloads. Exports are independent files and remain there until removed. There is no automatic rotation.

On macOS, use the files in `~/.quilldrop/build-tools/reports/`. Linux certification writes `dist/certification.tsv` and, when the browser UI group runs, `dist/ui-tests.xml` in the source tree. Each report replaces its previous version. Run one certification at a time per checkout. The installer uses temporary build logs and normally removes them when it exits.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
