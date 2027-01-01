# Verify replay handling and signed cleanup

[QD-09 · Issue #12](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/12)

## Local certification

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
2. On Linux run `bash tests/receiver-matrix.sh` with port 3000 free. Keep `dist/receiver-matrix.tsv`. The first run checks the source ZIP against the original file. Three synthetic local tests exercise the protected JAR, obfuscated JAR without optional tamper checks and plain JAR. The script restores the protected build artifact. No JAR is shipped in new invitations, even after a profile build.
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
