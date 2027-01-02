# Codex Cloud adapter

Quilldrop works in Codex Cloud only. Manual drag and drop cannot identify the destination. The first instruction checks the runtime before the agent opens any setup content. The bridge also checks the presence and canonical form of a nonzero CODEX_THREAD_ID before starting. An environment variable is a compatibility signal, not platform attestation. The chat must separately provide a private preview and the other prerequisites.

The version 1 status schema accepts a single line. Never include private IDs in status text.

| Phase | Input and response |
|---|---|
| Prerequisites | Advanced → Check Codex Cloud prerequisites copies a public check. Expect QD_READY_1 or QD_BLOCKED_1 followed by one of CODEX, SHELL, RUNTIME, FILES, PROCESS, STORAGE, VERIFY, THREAD, PREVIEW or UNKNOWN. Missing or uncertain Codex access returns QD_BLOCKED_1 CODEX. Paste this into Quilldrop to see the explanation. |
| Introduction and setup | Send intro with the named ZIP, or welcome alone. The signed package contains setup as README.txt. Require QD_CONNECT, one space, the private preview hostname, one space and the 64-character lowercase hex pin. A valid line can resume after a blocked status. It does not authenticate the receiver by itself. |
| Pairing | The desktop verifies the download and signs an acknowledgment. The Java preview returns a signed shutdown receipt. The original terminal remains open. |
| Exchange | Request uses single or multiple parts. Authenticate each message, verify the batch and return the encrypted reply. Use retry only for the original receiver. |
| End | Signed end authorizes receiver cleanup. Keep the separate encrypted deliverables. Verify the encrypted receipt before treating temporary-directory removal as reported. |
| Final checks | Automatic requests QD_HEALTH with a fresh reference and 28 ordered PASS, FAIL or UNKNOWN fields. Manual can copy the question and paste a fresh response. Each new reference starts with `v2-` and requires exactly one labeled answer per check in order, from `H01=PASS` through H28. Duplicate, missing, unrecognized and reordered fields are rejected. Only an older request can accept a positional reply of 6, 24 or 28 fields. Omitted legacy fields remain unknown. Plaintext visibility and recall are reported as expected when confirmed. See [check mapping](../../../../docs/Checks.md). This unsigned report never substitutes for the signed receipt. |

Edit phase templates in phases/ and the mandatory first instruction, status parsing and health report in contract.js. The compatibility, intro, welcome, setup, retry, request, single, multiple, roundtrip, recall, during, end and postcleanup sections are assembled by `bash scripts/build.sh --assets`. Local overrides cannot remove the mandatory first instruction from the handoff. The adapter does not call a private service API. Future providers should supply their own contract and tests and reuse the verified engine boundaries.

    bash certify.sh --only-contract

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
