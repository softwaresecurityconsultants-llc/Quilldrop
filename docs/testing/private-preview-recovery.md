# Private preview recovery

Quilldrop 0.5.71 · [Issue #1](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/1) · QD-12 · [PR #28](https://github.com/softwaresecurityconsultants-llc/Quilldrop/pull/28) · [cb6baa3](https://github.com/softwaresecurityconsultants-llc/Quilldrop/commit/cb6baa33aed431e3b0ba14a0fefbc022680b2d70)

> **Live test partially complete.** On macOS, Chrome displayed “404 Not found · No portal here” with the other account. Quilldrop showed the timeout and opened the recovery guide. Retry opened no sign-in prompt. Successful pairing after switching accounts remains unverified.

The three Quilldrop screenshots below come from the PR’s UI running in Chromium on Linux with disposable data and a simulated timeout. Dark blocks conceal the two pairing fields. The Mac observations are recorded separately. Exact macOS and Chrome versions were unavailable.

## 1. Reproduce the mismatch

Use a disposable chat and two authorized test accounts. Account A owns the Codex chat. Account B lacks access to its private preview. Keep certificate checks enabled. Use the standard Downloads folder and avoid other pairing attempts during the test.

1. In **Manual → Invite**, send the introduction and setup ZIP together in the test chat under A. Use **Connect** and paste that chat’s address and complete connection line.
2. In the default browser profile that Quilldrop opens, sign in to OpenAI as B. Confirm the active OpenAI account and workspace separately from the Chrome profile name.
3. Choose **Open in browser**. Record the browser response and whether a proof arrived. If the browser downloads a proof, check the active account and preview permissions before claiming reproduction.

![Manual Connect with both fields masked and Open in browser available](preview/connect.png)

## 2. Check the timeout

![Reconstruction of the Chrome error showing 404 Not found and No portal here](preview/chrome-404-reconstruction.png)

**Illustration only.** This recreates the wording observed in Chrome with a new drawing. The original browser screenshot is excluded for privacy. Record the actual browser response during each retest.

Leave Quilldrop open for 60 seconds. Expect a missing-download message, **Got a 404? Try these steps** and **Retry verification**. A timeout alone cannot establish the HTTP status or the reason access failed. Only record a 404 when the browser shows it.

![Missing proof after 60 seconds with the help and retry controls visible](preview/timeout.png)

## 3. Inspect the guide

Tab to **Got a 404? Try these steps** and press Enter. Check the account, workspace, Downloads and expiry instructions. Press Escape and verify that focus returns to the help button. Reopen it and try **Close**. Confirm both connection fields remain populated.

![Recovery guide with account selection, timing, retry and privacy advice](preview/help.png)

## 4. Recover in the same session

**Retry requests a fresh link. Chrome can reuse its existing login.** The lack of a new login prompt is tracked in [issue #30](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/30).

1. In the browser profile that opened the preview, use a new ChatGPT tab to switch to A and select the owning workspace. If needed, sign out and sign back in. If stale access persists, clear site data only for the exact affected preview hostname, then confirm A again. Avoid clearing unrelated site data.
2. With the original receiver still listening, close the guide and choose **Retry verification** once. Leave the original chat and ZIP in place. Avoid reloading the old download address.
3. Allow both downloads in the standard Downloads folder. Each file has its own 60-second window. Check the receiver proof, signed acknowledgment and shutdown receipt. Record any warning separately, including an unconfirmed receiver identity.
4. **Pass** when the original session pairs, the checks verify and the timeout help clears without a second setup upload. Record a missing receipt as unconfirmed shutdown. If blocked, capture the visible reason and keep the test open.

## Regression checklist

| Scenario | Expected result | Live status |
|---|---|---|
| Manual, account B | Browser 404, timeout and guide | PASS on Mac |
| Manual, B to A | Retry pairs in the original chat | PENDING |
| Manual, A from start | Pair directly without recovery help | PENDING |
| Automatic | Repeat mismatch and recovery in the dedicated Chrome profile. Check that setup is sent once. | PENDING |
| Closed listener | Confirm actual closure separately. Follow cleanup instructions in the original chat, then choose New Chat. | PENDING |
| Certificate or binding error | Show the specific failure and hide stale 404 help. Keep trust settings intact. | PENDING live |

The listener normally closes after ten minutes or on successful acknowledgment. A single 60-second timeout does not prove closure. Confirm cleanup separately for each test session. See [Browser verification](https://github.com/softwaresecurityconsultants-llc/Quilldrop/blob/cb6baa33aed431e3b0ba14a0fefbc022680b2d70/docs/Browser-Verification.md).

## Certification results

These results summarize the original certification runs. The keyboard focus check was repeated while capturing the guide. The seven local Linux groups used Chromium 156 and OpenJDK 21 on the equivalent local source tree. Browser tests used disposable profiles and local fixtures.

| Check | Result | Evidence |
|---|---|---|
| Local macOS | PASS | Maintainer’s validation script confirmed all 15 report groups. The raw Mac report is outside this bundle. |
| Automatic UI | PASS | 88 tests, zero failures in the XML report. Includes keyboard help and retry behavior. |
| Manual setup | PASS | Two tests, also repeated in headed Chromium under Xvfb. |
| Direct | PASS | Nine native checks and a local Java transfer covering a fresh challenge and signed shutdown. |
| Preflight | PASS | 18 unit and nine TLS checks. Optional live certificate and profile probes skipped. |
| Installer | PASS | Startup, signing recovery, update, tamper and replacement checks. |
| Thread | PASS | 28 checks including replay, expiry, binding and download errors. |
| Linux drag | PASS | Separate headed Java AWT Robot test under Xvfb. Covers drag and drop. |

### GitHub Actions snapshot

| Trigger | Ubuntu 24.04 | macOS 15 |
|---|---|---|
| [Pull request](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53158437594) | PASS | [Cancelled before start](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53158437594/job/164619404242) |
| [Branch push](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53158431579) | PASS | [Cancelled before start](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53158431579/job/164619416771) |

On cb6baa3, GitHub reported ARM64 runner capacity constraints on both initial attempts and both retries. No hosted Mac tests ran on those attempts.

The [Intel workflow change](https://github.com/softwaresecurityconsultants-llc/Quilldrop/commit/821bba64d482bb655785cf9010ede7b1b21e4531) selected `macos-15-intel`. The [PR build](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53163981788) and [push build](https://github.com/softwaresecurityconsultants-llc/Quilldrop/actions/runs/53163975788) both reached the build step. Check [current PR checks](https://github.com/softwaresecurityconsultants-llc/Quilldrop/pull/28/checks) for the latest commit before sign-off.

## Repeat certification

From the tested checkout, record the commit and use the platform commands below. Follow the [build guide](https://github.com/softwaresecurityconsultants-llc/Quilldrop/blob/cb6baa33aed431e3b0ba14a0fefbc022680b2d70/docs/Build.md) for prerequisites. Archive each report before the next invocation overwrites it.

**macOS · full local plan**

```bash
git rev-parse HEAD
bash certify.sh --mac
```

The staged Mac run saved its report at `$HOME/.quilldrop/build-tools/reports/certification.tsv`. Check that location if the terminal mentions a relative dist path.

**Linux · CI groups and separate drag test**

```bash
git rev-parse HEAD
bash certify.sh --only setup --only automatic-ui --only preflight --only installer
# Save dist/certification.tsv and dist/ui-tests.xml before continuing.
# The direct test needs port 3000 free.
bash certify.sh --only direct --only thread
# Save dist/certification.tsv again.
bash certify.sh --only drag
```

For visible browser checks on a desktop, run `bash certify.sh --only setup --only automatic-ui --headed`.

## Before closing issue #1

- [ ] Record the tested commit, app version, OS, Chrome version, mode and result for each outstanding scenario. Explain failures and skips.
- [ ] Attach a sanitized capture of successful recovery. Exclude private addresses, pairing values, identifiers, cookies, bookmarks and account details. Inspect the exported file and metadata before sharing.
- [ ] Verify CI on the reviewed commit, link the results to the PR and repeat the recovery test on the merged build.

**Result template** — Commit · OS and browser versions · Mode · Scenario · Expected behavior · Observed behavior · PASS / FAIL / SKIPPED / PENDING · Sanitized evidence · Follow-up
