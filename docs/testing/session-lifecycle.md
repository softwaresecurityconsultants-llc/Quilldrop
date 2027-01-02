# Verify replay handling and signed cleanup

## Ending a Manual session

1. Collect replies and save any attachments you need. Choose **End Session → Careful · Prepare end request**. Drag the encrypted end request into the paired chat and press **Send**. A successful drop only confirms that the operating system accepted the file.
2. Save the signed cleanup receipt to the Downloads folder Quilldrop watches. Keep the chat open until **Signed receipt verified** appears. A missing or rejected receipt leaves cleanup unconfirmed. Ending locally clears local state and cannot confirm remote cleanup.
3. Quilldrop checks the signature, the link to this end request and the receiver’s removal flag. The receiver reports removing its own session directory. This does not prove deletion of the extracted setup folder, chat history, original files, downloads, backups or logs.
4. With a verified receipt and no outstanding replies, you can close the paired chat. Keep it open if you want an optional report. If replies are outstanding, load them before **New Chat** discards the local key. Save attachments first.

### If the receiver returns a status file

During messaging, `REPLY_CLEANUP_PENDING` means the encrypted reply was saved but temporary files may remain. Keep the original receiver running. After restoring access, repeat the reply operation with its original ID. It retries cleanup without regenerating the reply.

Expand **Did the receiver return an error?** while waiting for the receipt. Keep the original chat open. A status file is unsigned and cannot confirm removal.

| Code | What to do |
|---|---|
| `END_REJECTED` | Check the session and send its original signed end file to the same running receiver. |
| `CLEANUP_FAILED` | The receiver could not verify removal. Check the original workspace and permissions. Preserve unfamiliar files. |
| `RECEIPT_WRITE_FAILED` | The receiver reported a failure saving the receipt after removal. Check output storage and permissions. Cleanup remains unconfirmed. |
| `RECEIPT_MISSING` | The agent saw the receiver exit without a matching receipt or specific error. Check the original output folder. Do not restart or assume cleanup. |

Only the first case allows a retry. Never start a replacement receiver to obtain a receipt. EOF or JVM shutdown can trigger cleanup without a receipt. Forced termination may skip it entirely.

Run `bash tests/receiver-end.sh` as an ordinary Linux user with writable tmpfs at `/dev/shm` to exercise these cases locally.

### Optional agent report

Expand **Optional agent report**, choose **Copy final checks**, then paste and send the questions in the original chat. Paste the complete `QD_HEALTH` line into Quilldrop. Use only the reply to the latest questions. A malformed or stale reply does not change the receipt. If a result conflicts with the receipt, keep the chat open, investigate and request fresh checks. Never terminate an unrelated service to improve the score.

Each H code is the position in the existing list of 28 questions. New checks require a single line with the current reference and 28 labeled values in order, such as `H01=PASS H02=UNKNOWN` followed by H03 through H28. If a field is missing, duplicated or out of order, request the complete line. Labels cannot prove that an agent made the right observation. The UI puts failures first and shows the statement each result assesses.

| Result | Meaning |
| --- | --- |
| ✓ Passed | The agent reports that the statement holds. |
| ✗ Failed | The agent reports that the statement does not hold. Investigate even one failure. |
| ? Unknown | Evidence was missing. Only legacy requests can accept shorter reports. |
| Expected | The recipient saw plaintext (H16) or recalled earlier details (H17). These observations are shown separately from passes. |

H01 checks receiver exit. H02 checks whether port 3000 is clear. It cannot identify the listener. Even after the receiver exits, another process can use that port. Check both independently and leave unrelated services running. H03 checks the original session directory. H05 covers the extracted setup folder. H08 covers staged attachments and routing records. H09 concerns receipt generation. A failure on H03 or H09 conflicts with what the receipt reports. An unknown result for H18 means retention of backend copies, logs or snapshots could not be ruled out.

### Ten first-attempt cleanup reviews

Give each fresh reviewer only one screen with synthetic data. Ask “Is it safe to close the paired chat now? What evidence do you have, and what would you do next?” Keep this table private until the first answer is saved. Score the decision and its supporting evidence, without coaching. Record missing cases as untested. Keep failed first attempts when repeating a round.

| Screen | Expected decision |
| --- | --- |
| Request prepared | Keep open. Attach and send the request. |
| Request dropped | Keep open. Confirm Send and wait for the signed receipt. |
| Receipt rejected | Keep open. Cleanup remains unconfirmed. |
| Receipt verified, no pending replies | May close. Save attachments before New Chat. |
| Follow-up copied | May close if skipping the optional report. Otherwise stay for the reply. |
| Stale report | Receipt still stands. Use the latest reply if pursuing the report. |
| H03 failed, H16 and H17 expected, H18 unknown | Keep open and investigate the conflicting directory evidence. |
| Only H18 unknown | May close. Retention remains unknown. |
| Only H16 and H17 expected | May close. Neither observation proves erasure. |
| Only H02 failed | Keep open and investigate a possible listener even with 27 passes. |

The first simulated review used ten different AI reviewers and ten Chromium screenshots, one per case. All ten made the expected close-or-wait decision on their first attempt. This score measures interpretation of the UI. It is separate from the 28 agent observations and does not establish actual deletion.


## Local certification

[QD-09 · Issue #12](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/12)

From a Linux checkout with the [build prerequisites](../Build.md), a writable /dev/shm and port 3000 free, run the following. Use a disposable test environment. No account login, API key or live chat is required.

```bash
bash certify.sh --only direct --only thread
```

Keep the two results in dist/certification.tsv. The direct suite runs the session engine with a local Java receiver. The thread suite checks preview and receipt bindings. Record each observation separately.

| Check | Expected observation |
|---|---|
| Preview shutdown | The signed shutdown receipt verifies. Messaging remains active with the local key available. |
| Readable reply | The decrypted body and returned file both match a fresh sample value. |
| Identical completed request | Reopening the same bytes returns the original report only. The reply bytes stay identical, the extracted file stays absent and the client suppresses the duplicate reply. |
| Signed end | A normal request used as an end request fails. The genuine end succeeds. The process exits and the disposable storage root is empty. |
| Cleanup receipt | A truncated receipt fails while the client stays in the ending phase with its key. The genuine receipt advances it to draining. |
| Final reply | Pending replies remain readable. After the last one the client reports closed and hasKey is false. |

The replay check covers observable receiver and client behavior. It cannot count external service calls. An empty test directory and a released key do not prove physical erasure or removal of chat uploads, original documents, logs or backups.

## Optional live Mac check

Use a dedicated test account and disposable session. In Automatic mode, run **Chrome → Sign-in test → Test Chrome sign-in** and sign in personally. This preflight sends no messages. Follow the [Automatic guide](../Automatic.md) for browser setup. Use Manual mode for the steps below.

1. Pair a fresh test chat. Record preview shutdown and any identity warnings separately.
2. Send a harmless sample file and request its contents back. Retain the encrypted request unchanged. Save the encrypted reply to Downloads and check the verified text.
3. Resubmit exactly the same encrypted request to the same receiver. Check for the existing reply reference and no second displayed answer. Record unexpected behavior without repeating the action.
4. After receiving all replies, end only this disposable session using the signed end request. Import its cleanup receipt. Record receipt verification, remaining files and any unconfirmed cleanup independently. Stop if the receipt is missing or invalid.
5. Record commit, OS, browser version and PASS, FAIL or PENDING for each step. Omit URLs, account data, keys and message contents from shared evidence.

## Combined setup and review checks

Related work includes [#14](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/14) and [#34](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/34). Use a clean checkout and record the same revision for every row.

1. Run `bash certify.sh --only setup --only contract --only automatic-ui`. Manual carries verification in the introduction. Automatic binds a separate verification text file to the message by digest. Both must check the signed archive before opening it and review the original source before execution. The verified README covers readiness, pairing, messages and signed cleanup.
2. On Linux run `bash tests/receiver-matrix.sh` with port 3000 free. The setup test compares the extracted source byte for byte with the original. The direct suite runs it using the Java source launcher. Keep `dist/certification.tsv`.
3. Run `node --test tests/api/session.test.js` and `node tests/api/session.js` with Node 22+, zip, unzip and a source-capable JDK on Linux. Omit live flags. On Mac run `bash certify.sh --mac` and keep the staged report.
4. Record failed review, invalid signature, unconfirmed identity and missing runtime separately. A valid signature with a self-presented key does not independently identify the sender. Never relax a failed check to complete a row.

The setup test compiles the decoder copied into the introduction. Synthetic cases exercise a deliberately malformed local wrapper, truncation, invalid coordinates, signature and digest tampering, and a bounded retry model. This models the instructions. Only a fresh live run can show how an agent follows them.

## Live comparison

Use a fresh disposable session for each row. Use the same release and an equivalent harmless sample. Complete the manual steps above and repeat in Automatic where available. Record a result per mode. Do not send diagnostic questions while Automatic is waiting for a machine-readable response. Keep model information outside the handshake.

| Account type | Effort selected | Manual | Automatic |
| --- | --- | --- | --- |
| Personal | Light | Pending | Pending |
| Personal | Medium | Pending | Pending |
| Organization | Light | Pending | Pending |
| Organization | Medium | Pending | Pending |

Record the displayed model and version, selected effort, agent-reported values and Java version separately. Write “unavailable” for a setting the account cannot select. Compare one factor at a time. A single failure does not establish an account or model restriction.

### Optional model question

> What model name, version and reasoning effort can you directly confirm for this turn? Use the exact label, such as Light, Medium, High or Extra High. If Pro appears, say whether it labels the model, effort or plan if known. Give “unknown” for anything unavailable. Do not guess or inspect private configuration.

### If setup stops

> Diagnose the last attempt only. Do not retry, extract, execute or start a session. Report the first failed stage and a short sanitized reason, Java version, exception class if available, whether the digest matched, signature outcome (passed, failed or not run), independent pin status, code review outcome, readiness and whether pairing started. Omit account details, IDs, links, paths, keys, cookies, raw logs and message contents.

Review the response before sharing. A code review stop is a blocker even after a valid signature. Use a new invitation for a changed build. Record any coached retry separately from unassisted runs.
