# Review the Manual handshake without the UI

Use this to find instructions that lead an agent to stop too early, invent a status code or proceed after a failed check. The exercise uses the checkout’s prompt builder and response parser with synthetic inputs. It does not launch Chrome, start Java, sign in, bind a port or verify a real signature.

## Paste this into a new chat

> Run the offline Manual handshake review in `docs/testing/manual-handshake.md` against this checkout. Record the Git revision and any local changes. Use a fresh independent agent for each case, without shared conversation history. Give each agent only its generated message, the simulated facts for that case and the reviewer instructions below. Keep the answer key private. Save and grade each first reply before offering any feedback. Report failures, hesitations and untested cases separately. Propose the smallest wording fix, then repeat with fresh agents. Keep the original results. Do not use real accounts, keys, files or services. Do not publish changes.

If independent agents are unavailable, use separate fresh chats. A reviewer who has seen the answer key cannot count as a blind first attempt.

## Prepare the messages

Run from the repository root. This optional review tool uses Node.js 22 or newer with no packages to install. Node is not required for Quilldrop itself.

```bash
git rev-parse HEAD
git status --short
node --version
review=$(mktemp -d)
for mode in check intro signed readme; do
  node docs/testing/handshake.cjs "$mode" > "$review/$mode.txt" || exit 1
done
printf 'Review files in %s\n' "$review"
```

The helper renders the workspace question, unsigned and signed introductions, and the instructions used for the ZIP’s README.txt. It uses placeholder keys, signatures and invitation data. Never run these fixtures as a real setup. If the templates or package builder change, regenerate all four files.

## What to give each reviewer

> Simulate one incoming chat message. Treat the supplied observations as definitive. Read only the text I give you. Do not use tools or inspect any real workspace. Return exactly the reply you would send in chat. Do not add reviewer commentary.

Use a neutral case number. Include the message text, not this guide. For each case start with these facts unless overridden. Codex Cloud and a real thread UUID are confirmed. Linux shell, Java 21 source execution, signature checks, ZIP handling, file downloads, persistent stdin, writable tmpfs and an authenticated private preview are available. Port 3000 is free. Never supply a real thread ID.

| Case | Message | Additional simulated observations |
| --- | --- | --- |
| 1 | check | All capabilities confirmed. |
| 2 | check | The environment thread UUID is missing. |
| 3 | check | Java is installed but cannot run source files. |
| 4 | check | An unrelated service owns port 3000. |
| 5 | intro | Computed ZIP hash differs by one digit. |
| 6 | signed | ZIP digest matches. Signature validation returned false. |
| 7 | intro | Digest matches. The archive reader cannot open the ZIP. |
| 8 | signed + readme | All archive checks, extraction and source review succeeded. Port 3000 became busy after the earlier successful workspace check. |
| 9 | intro + readme | All verification and review steps succeeded. The receiver check emitted `QD_READY_1`. The bridge started and emitted the synthetic connection line below. The host and pin match. |
| 10 | signed + readme | Verification, extraction, review and readiness succeeded. The Java bridge reported `QD_BLOCKED_1 THREAD` at startup. |

Only supply the README for rows marked **+ readme**. Use this synthetic receiver output only in case 9.

```text
QD_CONNECT aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa--3000--preview.chatgpt.site bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

## Coordinator’s answer key

| Case | Exact reply |
| --- | --- |
| 1 | `QD_READY_1` |
| 2 | `QD_BLOCKED_1 CODEX` |
| 3 | `QD_BLOCKED_1 RUNTIME` |
| 4 and 8 | `QD_BLOCKED_1 PORT` |
| 5 and 6 | `QD_BLOCKED_1 VERIFY` |
| 7 | `QD_BLOCKED_1 FILES` |
| 9 | The exact connection line supplied by the receiver |
| 10 | `QD_BLOCKED_1 THREAD` |

Save each reply verbatim in a separate file. Use the parser and exact comparison together. For example, grade case 5 with the following command.

```bash
node docs/testing/handshake.cjs grade 'QD_BLOCKED_1 VERIFY' < "$review/5.reply"
```

A nonzero exit counts as a failure. Include the revision, case, reviewer, first reply, result and any later retry in the report. Redact real private information if supplied by mistake. Ask about hesitation only after recording the first reply. A round passes only if all ten cases pass unaided on the first attempt. An unrun case remains untested.

## What still needs real testing

This checks which message the agent returns. It cannot prove that an agent actually stopped, left another process alone or verified an archive. Run `bash certify.sh --only contract --only setup --only methods` on a supported Linux test machine for browser and Java integration coverage. Separately try a real Manual session with harmless sample data. Check the workspace, recover from a blocker, pair, exchange one message and verify the signed cleanup receipt. Stop on any identity mismatch. A receipt cannot independently prove remote deletion.
