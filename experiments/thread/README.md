# Thread diagnostics

For local checks run `bash certify.sh --only-thread`. The fixture creates a disposable certificate and binds exclusively to loopback. The desktop uses the Rust preview verifier and the Java receiver. The standalone experiment shares its challenge parser with the Java integration tests.

For an authorized, separate trial, set QD_CHROME to the browser executable and QD_HOST to the exact preview domain. The server needs the real CODEX_THREAD_ID from its own workspace. Run the following from the source root.

```bash
cargo run --locked -p quilldrop-publish --features qa --bin qd-test -- thread-server
```

The temporary signer listens on loopback port 3000 for up to one hour. Adding `--cloud` binds all interfaces. Only use this option in a private authenticated preview environment. The signer prints its public fingerprint. Obtain a trusted pin independently for a meaningful comparison.

On the client set QD_HOST and, if available, QD_PIN to the 64-character lowercase fingerprint. Provide the expected conversation URL on standard input.

```bash
read -r -p 'Conversation URL ' url
printf '%s\n' "$url" | cargo run --locked -p quilldrop-publish --features qa --bin qd-test -- thread-client
unset url
```

The client requires the restricted preview roots. Stop on HTTP 401, redirect or TLS failure. The optional `thread-browser` command requires a pin and prints a link to open in an authorized browser. It watches the current user's Downloads folder for one matching file for 60 seconds. It leaves files in place. Neither a self-presented key nor a successful challenge provides platform attestation. The diagnostic reports QD_BLOCKED.

See [Thread identity](../../docs/Thread-Identity.md) and [Browser verification](../../docs/Browser-Verification.md).

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
