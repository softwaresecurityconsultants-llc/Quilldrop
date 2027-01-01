# One engine, multiple interfaces

The session engine is the authority for keys, sequencing, verification and cleanup receipts. An interface can render state and request operations. A browser adapter transfers artifacts. Separating those roles keeps site changes local to the adapter.

```text
Desktop UI today        Another UI in future
       │                       │
       └── shared session API ─┘
                  │
      Crypto, trust and session state
                  │
      Platform and transfer adapters
       ├─ Keychain signing and local inbox
       ├─ Manual file transfer
       └─ Chrome DevTools Protocol (CDP)
```

## Reusing the code

* See web/engine/session.js and tests/browser/driver.js. Create a session with the intended identity provider and browser requirement. Preserve the trust policy and browser challenge. Use prepare and commit for requests, openReply for replies, and prepareEnd, beginEnd and acceptReceipt for closing. Report the difference between a prepared file, a browser draft and a verified reply.
* Keep a single owner of a live session. Reusing the same library in two processes creates two independent sessions. To support simultaneous views later, serialize changes through one owner and assign read-only snapshots to other views. Do not duplicate private keys across UI processes.
* The current desktop still orchestrates browser tasks and the inbox. A future non-desktop client needs its own platform adapters and should extract common orchestration before sharing it. No public REST endpoint or multi-client service ships here.

## Testing the boundary

See [providers](Providers.md). Run bash scripts/certify.sh --cdp --pipe to exercise both browser adapters.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
