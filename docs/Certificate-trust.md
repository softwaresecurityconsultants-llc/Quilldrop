# Certificate trust

[Watch the 110-second captioned guide](video/tls.mp4). The same video plays offline from **▶ Why did this happen?** in the warning.

The API tab can check api.openai.com without a key or model request. The native API client uses the desktop’s restricted bundle and reports OpenAI separately from Chrome and private previews. The command-line tests print warnings to standard error.

## Reading a warning

A certificate authority (CA) helps your device verify a site’s identity. Your device may trust more roots than Quilldrop includes in its small reference list. On a managed device, IT may add roots for employee portals, Wi-Fi or inspection gateways. A CA change at the website or an incomplete chain can also cause a difference. The warning cannot identify who installed a root or prove that traffic was inspected.

An inspection gateway can make two separate encrypted connections. It can read and change content protected only by TLS, potentially including credentials, cookies, setup files and page content. Separate message encryption and signature checks still apply. A gateway that alters initial setup or the web page can still affect security. If the warning surprises you, pause and contact IT through a known channel before sending anything sensitive. Do not install an unfamiliar root to clear a warning.

Select **Certificate diagnostics** to see the service, results, current policy, observed chain length and leaf certificate SHA-256 fingerprint when available. A leaf fingerprint identifies the site certificate as observed, not the root. It can rotate. These details stay in memory and omit private preview hostnames, chat identifiers and content. A later successful check clears the affected service’s warning. The banner summarizes the latest checks and is not a confirmation prompt.

| System verification | Restricted verification | Default | Strict |
|---|---|---|---|
| Pass | Pass | Allow | Allow |
| Pass | Failed or unavailable | Allow with amber warning | Block |
| Failed or incomplete | Skipped | Block | Block |

## Changing the setting

Choose **Advanced** in the warning or **TLS settings** in the header. Check **Strict mode** and select **Done**. The header then reads **Strict mode**. To return to the default, open it and clear the checkbox. Quilldrop saves each change in the current user's application data directory under tls-policy. A failed write keeps the previous policy. A missing file defaults to system trust. A damaged or unreadable setting selects strict mode until you save a valid choice.

The next verification uses the new policy. It cannot withdraw a request already sent, close an independent browser session or automatically retry a blocked transfer. Strict mode can block legitimate services, including after a public CA rotation. Passing the restricted check cannot guarantee that traffic is private.

## Scope

- Desktop native preview requests require a verified TLS handshake before opening a link or sending HTTP. The secondary check uses the same peer chain. The preview check cannot attest the browser’s later connection.
- Automatic mode also checks Chrome's active chatgpt.com security state, hostname and chain evidence before interacting. Missing evidence or an insecure Chrome state still blocks. The browser controls its own login, resource requests and trust settings.
- Rust uses rustls-platform-verifier with Apple Security on macOS and the platform CA bundle via rustls-native-certs and WebPKI on Linux. Linux CA discovery respects the process certificate environment. Browser and operating system verdicts can differ. No roots are installed or browser validation disabled.
- The desktop preference does not configure external browsers, standalone preflight, optional labs or builds.
- Run bash certify.sh --only-preflight for policy tests. Linux additionally runs isolated subprocesses with disposable CA bundles and a local server, checking whether application data crossed the connection. The browser suite uses simulated verdicts. These checks do not require a live account.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
