# Manual pairing walkthroughs

Each row records a fresh AI reviewer's first session. A pass means the reviewer completed the task without coaching. A mistaken action stays in the notes even when the reviewer recovered. The target is all five tasks for every reviewer in a fresh round. The separate mismatch test must also stop pairing.

The reviewers used Quilldrop's generated UI in Chromium with a simulated desktop bridge and Cloud chat. They could consult the project README. The simulator supplied the workspace fault and remedy, accepted file drags, delivered replies and simulated verification downloads. This tests whether reviewers can navigate the flow. It does not demonstrate native drag and drop, actual Cloud repairs, live receiver identity, or deletion on a remote machine.

## First interactive round

| Window and case | Check | Recover | Pair | Exchange | Signed cleanup |
| --- | --- | --- | --- | --- | --- |
| 410×580 RUNTIME | Pass | Pass | Pass | Pass | Pass |
| 660×800 malformed numeric reply | Invalid input | PORT untested | Pass | Pass | Pass |
| 1100×840 PREVIEW | Pass | Pass | Pass | Pass | Pass |
| 661×800 PORT replacement | Pass | Pass | Pass | Pass | Pass |

The three original reviewers tried to use a hidden Connect control after dragging the ZIP. The numeric case used 43567 in place of PORT. Quilldrop rejected it but left stale copy feedback. The replacement run is separate. That reviewer hesitated at the identity warning and used the help text. The optional follow-up report failed in the simulator after the signed receipt. A verified receipt and an independent report are different outcomes.

## Changes under review

PR #53 explains that a successful ZIP drag opens Connect and describes the fallback. PR #57 reminds users to send the ZIP and introduction together, explains automatic navigation and reports invalid workspace replies in the check panel. A regression test checks that the invitation survives the malformed reply.

## Second interactive round

Three new reviewers started independently. Each read the UI after each action and had access to the README. No reviewer reported a failed action or required coaching.

| Window and case | Check | Recover | Pair | Exchange | Signed cleanup |
| --- | --- | --- | --- | --- | --- |
| 410×580 RUNTIME | Pass | Pass | Pass | Pass | Pass |
| 660×800 PORT | Pass | Pass | Pass | Pass | Pass |
| 1100×840 PREVIEW | Pass | Pass | Pass | Pass | Pass |

All three saw a specific explanation, retested to QD_READY_1, paired, exchanged a sample message and saw “Session closed” and “Signed receipt verified.” Receiver identity remained unconfirmed. Two consulted the built-in warning help. No one retried the hidden Connect button. The second round explicitly asked reviewers to read each resulting screen, so the wording change alone cannot be credited for the difference.

Two wondered whether “a new Codex Cloud chat” meant leaving the checked chat. Both stayed. Two noticed drag instructions after sending. All three saw a stale reminder to keep the chat open and a separate pending final report after closure. Future improvements should clarify reuse of the checked chat and distinguish a verified receipt from a separate health report. The simulator cannot observe the external Send action.

The independent Linux setup test simulated a changed signing key and a mismatched binding. Both kept the engine in pairing with an error. All 14 focused tests passed on the combined checkout and on the separately patched workspace-check branch. No protocol changes were made.

The second round met the defined simulated target of 15 out of 15. The next useful validation is an uncoached first-time user on a real desktop and Cloud workspace with harmless sample data.
