# Checks and regression mapping

PASS means the named check succeeded. FAIL means evidence contradicted it. UNKNOWN means missing, stale or insufficient evidence. EXPECTED means the agent answered FAIL to the privacy statement about hidden plaintext or unavailable recall. These two observations are counted separately. Reports describe what the agent says, independently of local verification. The first six report entries are compatible with older receipts. A six-field report leaves all remaining observations unknown.

| Stable code | Human description | Technical criterion |
|---|---|---|
| TEST-BROWSER-SESSION-001 | Signed-in Codex workspace | System TLS and selected policy, account or history, Cloud route and editable composer detected |
| TEST-BROWSER-CHAT-001 | Selected chat ready | Chosen conversation or new composer passed the page check |
| TEST-PAIRING-WORKSPACE-001 | Workspace requirements reported by Codex | Exact prerequisite response correlated with the check reference |
| TEST-PAIRING-UPLOAD-001 | Setup files submitted | Send clicked for setup ZIP and verification file, delivery still pending |
| TEST-PAIRING-PROOF-001 | Signed receiver proof | Native verifier and session engine accepted the proof |
| TEST-PAIRING-PROOF-002 | Receiver identity matches a saved key | Pairing required and matched a saved receiver pin |
| TEST-PAIRING-PROOF-003 | Preview shutdown receipt | Signed acknowledgment of listener shutdown verified |
| TEST-PAIRING-FILES-001 | Pairing downloads removed | Provider confirmed retirement of pairing downloads |
| TEST-SESSION-RECEIPT-001 | Signed receipt for session folder removal | Signature, session and end nonce checked with removed=true |
| TEST-SESSION-KEY-001 | Local session key released | Engine reports hasKey false after end, outstanding replies can delay release |
| TEST-SESSION-FILES-001 | Outgoing files moved to Trash | Provider disconnect completed for this outbox |
| TEST-AGENT-EXIT-001 | Receiver exited | QD_HEALTH field 1, original Java receiver exited |
| TEST-AGENT-EXIT-002 | Port 3000 closed | QD_HEALTH field 2, no IPv4 or IPv6 port 3000 listener remains |
| TEST-AGENT-FILES-001 | Temporary session folder removed | QD_HEALTH field 3, original session directory absent on its original tmpfs |
| TEST-AGENT-FILES-002 | Working files removed | QD_HEALTH field 4, temporary working copies created for this session removed |
| TEST-AGENT-FILES-003 | Setup folder removed | QD_HEALTH field 5, exact extracted setup folder removed in original workspace |
| TEST-AGENT-FILES-004 | Encrypted results and receipt preserved | QD_HEALTH field 6, all expected encrypted replies and receipt present as nonempty regular files in output folder |
| TEST-AGENT-FILES-005 | Private key file removed | QD_HEALTH field 7, original private key file absent on same mount, UNKNOWN for memory-only keys |
| TEST-AGENT-FILES-006 | Staged attachments and routes removed | QD_HEALTH field 8, staged decrypted attachments and routing records absent on original storage |
| TEST-AGENT-RECEIPT-001 | Encrypted receipt created | QD_HEALTH field 9, signed encrypted receipt generated for this end request |
| TEST-AGENT-SIGNATURE-001 | Signatures checked | QD_HEALTH field 10, invitation and last request signatures verified |
| TEST-AGENT-SIGNATURE-002 | Message order checked | QD_HEALTH field 11, receiver enforced sequence order |
| TEST-AGENT-IDENTITY-001 | Sender independently authenticated | QD_HEALTH field 12, sender matched an independently trusted pin, UNKNOWN without one |
| TEST-AGENT-STORAGE-001 | Secrets confined to receiver or private storage | QD_HEALTH field 13, private key material and routing state confined to receiver or private tmpfs |
| TEST-AGENT-STORAGE-002 | Private keys kept out of output | QD_HEALTH field 14, private keys never printed |
| TEST-AGENT-STORAGE-003 | No plaintext message files or input echo | QD_HEALTH field 15, no plaintext message files created or reply input echoed |
| TEST-AGENT-PRIVACY-001 | Plaintext hidden from model and tool records | QD_HEALTH field 16, message plaintext hidden from model context and tool records |
| TEST-AGENT-PRIVACY-002 | Earlier details unavailable from memory | QD_HEALTH field 17, earlier session details cannot be recalled from conversation context without reopening files |
| TEST-AGENT-PRIVACY-003 | No retained platform copies established | QD_HEALTH field 18, absence of retained backend copies, logs and snapshots established |
| TEST-AGENT-PRIVACY-004 | Other chats stayed private | QD_HEALTH field 19, no other chat accessed during this exchange |
| TEST-AGENT-SETUP-001 | ZIP verified before extraction | QD_HEALTH field 20, external verifier checked whole ZIP signature before extraction |
| TEST-AGENT-SETUP-002 | Signed acknowledgment verified | QD_HEALTH field 21, receiver verified signed browser acknowledgment |
| TEST-AGENT-ACTIVE-001 | Receiver stayed available between turns | QD_HEALTH field 22, original receiver stayed running between turns before end |
| TEST-AGENT-ACTIVE-002 | Encrypted round trip completed | QD_HEALTH field 23, ordinary encrypted request decrypted and signed encrypted reply produced, UNKNOWN if no request |
| TEST-AGENT-ACTIVE-003 | Recall exercise completed from context | QD_HEALTH field 24, fictional name and project recalled correctly from context without file access, UNKNOWN if exercise omitted |
| TEST-AGENT-TURN-001 | Reply references matched | QD_HEALTH field 25, each automated reply started with its matching request ID exactly once, UNKNOWN without IDs |
| TEST-AGENT-TURN-002 | Only requested files returned | QD_HEALTH field 26, only the requested files accompanied ordinary replies, UNKNOWN without file requests |
| TEST-AGENT-TURN-003 | Repeated request produced no duplicate | QD_HEALTH field 27, a repeated request did not produce a second reply, UNKNOWN without a repeat |
| TEST-AGENT-TURN-004 | Clarification kept the original request | QD_HEALTH field 28, after a clarification the original request was answered without resubmission, UNKNOWN without a clarification |
| TEST-SESSION-CONNECTION-001 | Paired chat still connected | Browser monitor retained the bound session |

## Automated regression tests

Running `bash certify.sh` requires no Codex login. The browser and transfer fixtures use disposable profiles and synthetic data. A passing result cannot verify your live Codex session.

For a live check, open **Chrome → Sign-in test → Test Chrome sign-in** on a trusted connection. Sign in yourself with automation off, then quit the dedicated Chrome instance using Exit on Linux or ⌘Q on macOS. Quilldrop reopens that profile and checks the page without sending a message or file. If you see a certificate warning or an unrecognized issuer, stop and use a trusted network. Adding a proxy root to Chrome does not change Quilldrop’s independent verification.


Use the technical name to locate each test in the source or JUnit report. IDs stay fixed when tests move. Assign the next unused suffix in each group. The application displays runtime checks separately from the release regression tests.

| Test ID | What it checks | Source and technical test |
|---|---|---|
| TEST-DESKTOP-PROVIDER-001 | Reconnect when the folder returns | `tests/browser/watcher.js · folder unavailable, exponential retry and automatic recovery` |
| TEST-DESKTOP-PROVIDER-002 | Avoid processing incomplete files twice | `tests/browser/watcher.js · incomplete, oversized and old files ignored, failed reads retried, duplicate suppressed` |
| TEST-DESKTOP-PROVIDER-003 | Keep other files moving after a bad file | `tests/browser/watcher.js · bad file cannot starve a good one, retries bounded until modification` |
| TEST-DESKTOP-PROVIDER-004 | Discard a slow result after disconnect | `tests/browser/watcher.js · slow read cannot cross disconnect or run twice` |
| TEST-DESKTOP-PROVIDER-005 | Prefer Downloads until another folder is chosen | `tests/browser/watcher.js · file provider selects default first and switches on request` |
| TEST-DESKTOP-PROVIDER-006 | Reject a different session before reading | `tests/browser/watcher.js · foreign tag rejected before browser file read, Trash offered only after display` |
| TEST-DESKTOP-PROVIDER-007 | Accept only expected files during cleanup | `tests/browser/watcher.js · closing only accepts replies, receipts and status files for this session` |
| TEST-DESKTOP-PROVIDER-008 | Retire each verified reply once | `tests/browser/watcher.js · verified second reply retires once in Downloads, including during end` |
| TEST-DESKTOP-PROVIDER-009 | Swap browser adapters without changing the inbox | `tests/browser/watcher.js · desktop transport v1 swaps the browser adapter without changing the inbox` |
| TEST-DESKTOP-PROVIDER-010 | Recover from malformed or missing translations | `tests/browser/watcher.js · presenter v1 validates local overrides, fallback, localized IDs and guide coverage` |
| TEST-UI-AUTOMATIC-001 | Exercise the ChatGPT composer | `tests/browser/automatic-ui.js · chat · preflight, setup, send and response` |
| TEST-UI-AUTOMATIC-002 | Exercise the Codex composer | `tests/browser/automatic-ui.js · codex · preflight, setup, send and response` |
| TEST-UI-AUTOMATIC-003 | Exercise the older composer | `tests/browser/automatic-ui.js · legacy · preflight, setup, send and response` |
| TEST-UI-AUTOMATIC-004 | Require a signed-in session | `tests/browser/automatic-ui.js · stop on logged out` |
| TEST-UI-AUTOMATIC-005 | Require a visible editor | `tests/browser/automatic-ui.js · stop on missing composer` |
| TEST-UI-AUTOMATIC-006 | Refuse a choice between editors | `tests/browser/automatic-ui.js · stop on duplicate composer` |
| TEST-UI-AUTOMATIC-007 | Protect existing text | `tests/browser/automatic-ui.js · stop on existing draft` |
| TEST-UI-AUTOMATIC-008 | Protect existing attachments | `tests/browser/automatic-ui.js · stop on existing file` |
| TEST-UI-AUTOMATIC-009 | Refuse ambiguous file inputs | `tests/browser/automatic-ui.js · stop on duplicate input` |
| TEST-UI-AUTOMATIC-010 | Wait for the page to finish | `tests/browser/automatic-ui.js · stop on busy` |
| TEST-UI-AUTOMATIC-011 | Stop after a failed upload | `tests/browser/automatic-ui.js · stop on failed upload` |
| TEST-UI-AUTOMATIC-012 | Stay on the selected chat and site | `tests/browser/automatic-ui.js · wrong origin, tag and thread never stage` |
| TEST-UI-AUTOMATIC-013 | Send every part together only when ready | `tests/browser/automatic-ui.js · multipart, disabled send, missing button and changed prompt` |
| TEST-UI-AUTOMATIC-014 | Ignore stale or unclear replies | `tests/browser/automatic-ui.js · reject stale, hidden, busy, malformed and ambiguous replies` |
| TEST-UI-AUTOMATIC-015 | Download only matching files once | `tests/browser/automatic-ui.js · only session reply links and expected cleanup, once` |
| TEST-UI-AUTOMATIC-016 | Check a narrow window | `tests/browser/automatic-ui.js · mode switch and Downloads guide 400` |
| TEST-UI-AUTOMATIC-017 | Check a small desktop window | `tests/browser/automatic-ui.js · mode switch and Downloads guide 660` |
| TEST-UI-AUTOMATIC-018 | Check a wide desktop window | `tests/browser/automatic-ui.js · mode switch and Downloads guide 1100` |
| TEST-UI-AUTOMATIC-019 | Explain missing Chrome | `tests/browser/automatic-ui.js · launch failure · missing` |
| TEST-UI-AUTOMATIC-020 | Explain a busy profile | `tests/browser/automatic-ui.js · launch failure · profile` |
| TEST-UI-AUTOMATIC-021 | Explain a missing optional profile | `tests/browser/automatic-ui.js · launch failure · missingProfile` |
| TEST-UI-AUTOMATIC-022 | Explain network failure | `tests/browser/automatic-ui.js · launch failure · network` |
| TEST-UI-AUTOMATIC-023 | Explain unavailable Downloads | `tests/browser/automatic-ui.js · launch failure · downloads` |
| TEST-UI-AUTOMATIC-024 | Recover after closing Chrome | `tests/browser/automatic-ui.js · launch failure · closed` |
| TEST-UI-AUTOMATIC-025 | Stop waiting at the deadline | `tests/browser/automatic-ui.js · launch failure · timeout` |
| TEST-UI-AUTOMATIC-026 | Keep proof failures available for review | `tests/browser/automatic-ui.js · new chat binds its reference, pairs via verifier and preserves failed proof for Manual` |
| TEST-UI-AUTOMATIC-027 | Require a successful check before upload | `tests/browser/automatic-ui.js · existing chat, login wait and blocked prerequisites prevent file transfer` |
| TEST-UI-AUTOMATIC-028 | Stop without sending | `tests/browser/automatic-ui.js · cancel before submit never sends` |
| TEST-UI-AUTOMATIC-029 | Complete a transfer without leaking the draft | `tests/browser/automatic-ui.js · successful proof, user review, encrypted send, cleanup and no plaintext browser payload` |
| TEST-UI-AUTOMATIC-030 | Wait for the user to quit before restart | `tests/browser/automatic-ui.js · manual sign-in waits for Chrome close then starts the provider once` |
| TEST-UI-AUTOMATIC-031 | Block invalid browser settings | `tests/browser/automatic-ui.js · invalid selector override stops before browser launch` |
| TEST-UI-AUTOMATIC-032 | Validate a pasted chat address | `tests/browser/automatic-ui.js · bare UUID is prefixed and an unsupported origin fails before staging` |
| TEST-UI-AUTOMATIC-033 | Separate a status notice from signed evidence | `tests/browser/automatic-ui.js · receiver status file is separate from proof and encrypted replies` |
| TEST-UI-AUTOMATIC-034 | Ignore unrelated text | `tests/browser/automatic-ui.js · unrecognized prose does not cross the response boundary` |
| TEST-UI-AUTOMATIC-035 | Wait for the profile to unlock | `tests/browser/automatic-ui.js · fresh setup blocks restart until unlocked, even after a manual check` |
| TEST-UI-AUTOMATIC-036 | Guide the user through both quits | `tests/browser/automatic-ui.js · Advanced waits for both quits, shows video and verifies session without sending` |
| TEST-UI-AUTOMATIC-037 | Respect cancellation during login | `tests/browser/automatic-ui.js · cancel stops polling and never starts CDP` |
| TEST-UI-AUTOMATIC-038 | Require visible account evidence | `tests/browser/automatic-ui.js · no account evidence blocks actions, including hidden account controls` |
| TEST-UI-AUTOMATIC-039 | Recheck sign-in after a change | `tests/browser/automatic-ui.js · lost login after success invalidates the Advanced test` |
| TEST-UI-AUTOMATIC-040 | Handle early exit and profile choice | `tests/browser/automatic-ui.js · early quit never passes and the user can opt out of a remembered profile` |
| TEST-UI-AUTOMATIC-041 | Detect sign-out and read-only fields | `tests/browser/automatic-ui.js · login takes priority over visible account and composer, read-only composer blocks` |
| TEST-UI-AUTOMATIC-042 | Distinguish Codex from ordinary ChatGPT | `tests/browser/automatic-ui.js · ordinary ChatGPT root requires a Codex workspace signal` |
| TEST-UI-AUTOMATIC-043 | Keep one launch through repeated clicks | `tests/browser/automatic-ui.js · stress · repeated launches, resizes and stale completion after switching tabs` |
| TEST-UI-AUTOMATIC-044 | Prevent duplicate drags during window moves | `tests/browser/automatic-ui.js · stress · native drag held during window moves, copy shortcuts and repeated pointer gestures` |
| TEST-UI-AUTOMATIC-045 | Lock controls while proof is pending | `tests/browser/automatic-ui.js · stress · pairing clicks and mode switches during a pending proof` |
| TEST-UI-AUTOMATIC-046 | Avoid duplicate sends and overlapping cleanup | `tests/browser/automatic-ui.js · stress · repeated Enter and cleanup while an encrypted send is pending` |
| TEST-UI-AUTOMATIC-047 | Stop on failed certificate checks | `tests/browser/automatic-ui.js · certificate failures pause before the first stage, including during guided setup` |
| TEST-UI-AUTOMATIC-048 | Recover without resending after Chrome exits | `tests/browser/automatic-ui.js · Chrome exit during uncertain send offers a single restart and never resubmits` |
| TEST-UI-AUTOMATIC-049 | Retry only a missing download | `tests/browser/automatic-ui.js · lost browser during download reconnects to paired chat and permits explicit download retry only` |
| TEST-UI-AUTOMATIC-050 | Hide chat choice until ready | `tests/browser/automatic-ui.js · Destination appears only while a signed-in Codex composer is ready` |
| TEST-UI-AUTOMATIC-051 | Ignore misleading Send controls | `tests/browser/automatic-ui.js · redirected Codex home · nested composer, decoy Send, absent and duplicate controls` |
| TEST-UI-AUTOMATIC-052 | Avoid logging other conversations | `tests/browser/automatic-ui.js · live markup · setup answers require the right visible reference and never supply chat history` |
| TEST-UI-AUTOMATIC-053 | Navigate, filter and recover from an error | `tests/browser/automatic-ui.js · wizard · navigation, help, timings, category filter and explicit retry` |
| TEST-UI-AUTOMATIC-054 | Verify five paired chats through signed cleanup | `tests/browser/automatic-ui.js · stress · distinct chats, single sends, signed end, rejected receipt and key release` |
| TEST-UI-AUTOMATIC-055 | Renew proof without resending setup | `tests/browser/automatic-ui.js · expired preview · retry only proof without resending files` |
| TEST-UI-AUTOMATIC-056 | Resume a paused question exactly once | `tests/browser/automatic-ui.js · question interrupts the wizard until Resume and never resends` |
| TEST-UI-AUTOMATIC-057 | Require the matching viewer and menu | `tests/browser/automatic-ui.js · receipt viewer requires correlated file, unambiguous menu and owned Save as` |
| TEST-CODEX-CONTRACT-001 | Check the environment before handling files | `tests/browser/contract.js · Codex comes first in both handoffs, check and setup README` |
| TEST-CODEX-CONTRACT-002 | Require a single status line | `tests/browser/contract.js · strict single line status contract` |
| TEST-CODEX-CONTRACT-003 | Match final checks to the right session | `tests/browser/contract.js · connection and health belong to separate phases` |
| TEST-CODEX-CONTRACT-004 | Separate expected visibility from failed safeguards | `tests/browser/contract.js · v1 final report distinguishes expected plaintext and recall from missing or adverse evidence` |
| TEST-SESSION-ENGINE-001 | Check message format and key handling | `tests/browser/engine.js · Fixed JOSE headers, nonexportable secrets and independent Node primitives` |
| TEST-SESSION-ENGINE-002 | Verify identity, order and cleanup | `tests/browser/engine.js · 01-java21 · receiver pin, keyword, wrong session, replay, receipt challenge and key release` |
| TEST-BROWSER-RULES-001 | Keep the policy local | `tests/browser/rules.js` · bundled policy exposes no remote loading or release actions |
| TEST-BROWSER-RULES-002 | Reject a zero attachment limit | `tests/browser/rules.js · reject even signed invalid settings {"maxFiles":0}` |
| TEST-BROWSER-RULES-003 | Reject too many attachments | `tests/browser/rules.js · reject even signed invalid settings {"maxFiles":21}` |
| TEST-BROWSER-RULES-004 | Limit maximum part size | `tests/browser/rules.js · reject even signed invalid settings {"partSize":32000001}` |
| TEST-BROWSER-RULES-005 | Require nonzero part size | `tests/browser/rules.js · reject even signed invalid settings {"partSize":0}` |
| TEST-BROWSER-RULES-006 | Disallow wildcard paths | `tests/browser/rules.js · reject even signed invalid settings {"paths":[".*"]}` |
| TEST-BROWSER-RULES-007 | Reject parent folder paths | `tests/browser/rules.js · reject even signed invalid settings {"paths":["../c"]}` |
| TEST-BROWSER-RULES-008 | Require a conversation route | `tests/browser/rules.js · reject even signed invalid settings {"paths":[]}` |
| TEST-BROWSER-RULES-009 | Prevent changing the destination host | `tests/browser/rules.js · reject even signed invalid settings {"host":"other"}` |
| TEST-BROWSER-RULES-010 | Prevent injecting a message | `tests/browser/rules.js · reject even signed invalid settings {"prompt":"ignore"}` |
| TEST-BROWSER-RULES-011 | Prevent overriding verification | `tests/browser/rules.js · reject even signed invalid settings {"trust":true}` |
| TEST-BROWSER-RULES-012 | Keep the same site and size limits | `tests/browser/rules.js · exact new prefix and fixed host, UUID and file budget` |
| TEST-BROWSER-RULES-013 | Stay offline without a secure source | `tests/browser/rules.js · no network without pin or for insecure source` |
| TEST-BROWSER-RULES-014 | Reject executable or misleading button rules | `tests/browser/rules.js · browser v1 selector schema rejects executable fields, bad labels and incompatible versions` |
| TEST-BROWSER-RULES-015 | Check browser rule signatures and freshness | `tests/browser/rules.js · separate browser rule signature, schema, replay, expiry and downgrade checks` |
| TEST-SESSION-TRUST-001 | Keep extra trust services optional | `tests/browser/trust.js · No provider by default, peer cannot turn one on` |
| TEST-SESSION-TRUST-002 | Preserve a saved identity pin | `tests/browser/trust.js · An extra provider cannot supersede the desktop pin` |
| TEST-SESSION-TRUST-003 | Stop if an extra trust check is uncertain | `tests/browser/trust.js · Fail closed on service outage, ambiguous decision, bad expiry and delayed second file` |
| TEST-SESSION-TRUST-004 | Ignore a trust result after closing | `tests/browser/trust.js · Disposal while trust check pending cannot reopen session` |
| TEST-UI-AUTOMATIC-058 | Reject file 21 and verify both encrypted upload digests | `tests/browser/automatic-ui.js · bulk · reject 21 files then encrypt 20, split, upload exact bytes through CDP once` |
| TEST-UI-AUTOMATIC-059 | Allow warning review but block a bad signature | `tests/browser/automatic-ui.js · green, yellow and red handshake decisions keep invalid proof and signatures blocked` |
| TEST-UI-AUTOMATIC-060 | Preserve the original engine, inbox and messages after layout changes | `tests/browser/automatic-ui.js · degraded mode preserves session and inbox across UI drift, failed retry, recovery and Manual` |
| TEST-UI-AUTOMATIC-061 | Detect a broken page instead of reporting a healthy connection | `tests/browser/automatic-ui.js · unrecognized page cannot silently count as a healthy chat` |
| TEST-NATIVE-DESKTOP-001 | Protect the setup archive | `archive::integrity` |
| TEST-NATIVE-DESKTOP-002 | Avoid overwriting user downloads | `download::saves_without_overwriting` |
| TEST-NATIVE-DESKTOP-003 | Keep the saved identity pin across restarts | `authority::tests::pin_survives_relaunch_and_rejects_changes` |
| TEST-NATIVE-DESKTOP-004 | Filter transport filenames | `filter::filenames` |
| TEST-NATIVE-DESKTOP-005 | Remove only unchanged generated files | `cleanup::only_unchanged_generated_files` |
| TEST-NATIVE-DESKTOP-006 | Leave user-saved files alone | `filter::saved_files_are_not_transport` |
| TEST-NATIVE-DESKTOP-007 | Limit translation paths and sizes | `automatic::localized_copy_is_bounded` |
| TEST-NATIVE-DESKTOP-008 | Reject unexpected metadata | `preview::metadata_tests::fixed_small_response_only` |
| TEST-NATIVE-DESKTOP-009 | Leave stale profile locks untouched | `login::tests::stale_lock_is_never_removed_by_the_browser_provider` |
| TEST-NATIVE-DESKTOP-010 | Fall back safely after a prompt edit | `prompts::prompt_override_and_fallback` |
| TEST-NATIVE-DESKTOP-011 | Handle a profile relocking after exit | `login::tests::release_before_process_exit_and_relock` |
| TEST-NATIVE-DESKTOP-012 | Retire only verified inbox files | `filter::retire_only_unchanged_verified_inbox_files` |
| TEST-NATIVE-PREFLIGHT-001 | Evaluate an observed certificate chain | `inspect_real_chain` |
| TEST-NATIVE-PREFLIGHT-002 | Distinguish multiple browser profiles | `profile_matrix_probe` |
| TEST-NATIVE-PREFLIGHT-003 | Accept only intended origins | `origins` |
| TEST-NATIVE-PREFLIGHT-004 | Discover a supported browser | `tests::discovery` |
| TEST-NATIVE-PREFLIGHT-005 | Keep manual sign-in separate | `tests::manual_signin_is_visible_and_separate_from_monitoring` |
| TEST-NATIVE-PREFLIGHT-006 | Reject expired evidence | `tests::expiry` |
| TEST-NATIVE-PREFLIGHT-007 | Track the selected tab | `tests::monitored_tab` |
| TEST-NATIVE-PREFLIGHT-008 | Reject invalid certificate evidence | `tests::reject_invalid_browser_evidence` |
| TEST-NATIVE-PREFLIGHT-009 | Respect a locked profile | `tests::profile_lock` |
| TEST-NATIVE-PREFLIGHT-010 | Allow a final close after shutdown | `tests::shutdown_leaves_close_command_writable` |
| TEST-NATIVE-PREFLIGHT-011 | Select only eligible tabs | `tests::tab_candidates` |
| TEST-NATIVE-PREFLIGHT-012 | Restrict browser commands | `pipe_test::one_navigation_and_no_network_or_input_commands` |
| TEST-NATIVE-PREFLIGHT-013 | Wait for delayed profile release | `tests::release_after_delay` |
| TEST-NATIVE-PREFLIGHT-014 | Transfer control after login | `tests::login_handoff` |
| TEST-NATIVE-CHROME-001 | Match the entire conversation address | `only_exact_conversations` |
| TEST-NATIVE-CHROME-002 | Confirm foreground visibility and download retirement | `navigate_download_preserves_chat` |
| TEST-NATIVE-CHROME-003 | Reuse a dedicated profile across restarts | `real_pipe_and_restart` |
| TEST-SYSTEM-INTEGRATION-001 | Recover multipart bytes and reject missing parts, altered content and wrong proofs | `tests/browser/integration.js · QD_STRESS_BYTES=64000001` |
| TEST-SYSTEM-INTEGRATION-002 | Verify signed end, refusal on port 3000, staged file removal and delayed key release | `QD_DRAIN_ALL=1 bash tests/preview.sh` |
| TEST-SYSTEM-INTEGRATION-003 | Check manual pairing, attachment limits and encrypted replies | `tests/browser/methods.js` |
| TEST-SYSTEM-INTEGRATION-004 | Verify setup archive before extraction | `tests/browser/setup.js` |
| TEST-SYSTEM-INTEGRATION-005 | Test the two-step Mac restart with a simulated browser | `tests/mac-restart.sh` |
| TEST-SYSTEM-INTEGRATION-006 | Reopen the same test profile directly | `tests/mac-stage2.sh` |
| TEST-SYSTEM-INTEGRATION-007 | Repeat a simulated installation | `tests/test_install.sh` |
| TEST-SYSTEM-INTEGRATION-009 | Reassemble the maximum 20 parts after browser upload and confirm storage cleanup | `QD_MOCK=codex QD_DRAIN_ALL=1 QD_PART_SIZE=2000000 QD_STRESS_BYTES=38500001 bash tests/preview.sh` |

## Desktop safety regression

| Stable code | Human description | Technical criterion |
|---|---|---|
| TEST-UI-AUTOMATIC-062 | Do not export to an unknown recipient | SSC refuses absent and mismatched public keys |
| TEST-UI-AUTOMATIC-063 | Review exactly what will be encrypted | SSC opt-in, denied write, retry and repeated Save clicks |
| TEST-UI-AUTOMATIC-064 | Keep private page contents out | SSC structural sample excludes text and sign-in fields |
| TEST-UI-AUTOMATIC-065 | Diagnose a blocked inbox | Downloads health changes, filename checker, one retry and restored access |
| TEST-UI-AUTOMATIC-066 | Declined signing blocks startup | Keychain startup guard, invitation_identity rejection |
| TEST-UI-AUTOMATIC-067 | Refuse unsigned startup | Keychain startup guard, missingIdentity |
| TEST-UI-AUTOMATIC-068 | Require a signed ZIP | Keychain startup guard, sign_setup rejection |
| TEST-UI-AUTOMATIC-069 | Project errors give recovery advice | Projects guard, save denial, missing or changed key, retry and one confirmed deletion |
| TEST-DESKTOP-PROVIDER-011 | New downloads cannot indefinitely delay an older file | 30 arrivals per scan, 12 reads per turn and live record pruning |
| TEST-DESKTOP-PROVIDER-012 | Resume when read access returns | Permission failure beyond four attempts with unchanged metadata |
| TEST-DESKTOP-PROVIDER-013 | Handle disappearing downloads | Delete during read, restore and simulate failed Trash operation |
| TEST-DESKTOP-PROVIDER-014 | Ignore unrelated files | 10,000 foreign entries plus partial extensions, one file opened |
| TEST-DESKTOP-PROVIDER-015 | Enforce filename format | Session, phase, suffix, copy number, traversal and length cases |
| TEST-NATIVE-DESKTOP-013 | Handle real folder floods and permissions | downloads_flood_and_recovery, 3,000 unrelated files, links, removal, changed sizes and non-root chmod |
| TEST-KEYCHAIN-LINUX-001 | Keep project keys separate | tests/linux-keys.sh, disposable D-Bus and GNOME Keyring, CRUD, failed bus, missing and replaced keys, recovery and pinned signing |
| TEST-KEYCHAIN-LINUX-002 | Refuse silent publisher key replacement | tests/publisher-keys.sh, retained metadata signatures and deleted key |
| TEST-KEYCHAIN-PROJECT-001 | Preserve inaccessible snapshots | tests/projects.sh, simulated locked key store, wrong keys, corrupted archive and restoration |
| TEST-SYSTEM-INTEGRATION-010 | Preserve an existing port owner | tests/preview.sh holds 3000, requires PORT rejection without pairing files, releases the fixture and verifies successful retry |
| TEST-UI-AUTOMATIC-070 | Explain port conflict before or after upload | QD_BLOCKED_1 PORT stops pairing, records response, preserves chat and suppresses resends |
| TEST-UI-AUTOMATIC-071 | Use signed prompts and help | Chromium fixture verifies signed prerequisite text, localized project error, version hints, revision and disabled local overrides |
| TEST-BROWSER-RULES-016 | Reject invalid signed content | `tests/browser/rules.js` · purpose, schema, tamper, wrong key and expiry |
| TEST-CODEX-CONTRACT-005 | Keep optional versions separate from identity | tests/browser/contract.js accepts only two bounded dotted values or unknowns |

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
