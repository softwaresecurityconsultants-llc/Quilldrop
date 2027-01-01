# Shipping Quilldrop

For release planning only. Jurisdiction, destination, end user, intended use, release form and the versions actually distributed all matter. This demo has no export classification or legal clearance.

## What changed

The Java receiver uses platform security APIs in a separately installed JDK. The desktop uses Web Crypto in its webview and Mac system services. The generated receiver setup contains application source, public data and instructions. It includes no runtime or separately packaged cryptography library. The optional offline reference verifier uses Rust and ring.

A message format has no single software license. Licensing follows the implementation and any copied or modified code. Using runtime APIs generally reduces redistribution work. Bundling a JDK or native dependency changes the inventory. Check the exact vendor and release. OpenJDK generally uses GPLv2 with the Classpath Exception for covered code. Oracle JDK terms can differ.

The desktop still has Rust dependencies. [Native notices](Native-Notices.txt) are a starting point. The [MIT license](../LICENSE) covers the original software. Before redistribution confirm ownership, source provenance and project licensing, inventory the actual artifacts and provide required notices, licenses, source or relinking materials as applicable. Removing a dependency does not extinguish obligations for old distributions or reused code.

## Export review

Under US rules, using platform cryptography does not automatically exempt a messaging app. Confidentiality is a core feature here. Review EAR jurisdiction and Category 5 Part 2 for the product and distribution, including the generated receiver sent to a remote environment. Assess source, binaries, public release and private transfers separately. Check whether published encryption source conditions and notification, License Exception ENC classification, review or reporting requirements, or mass-market provisions apply. Avoid assuming public availability or free distribution settles the question. Screen destinations, parties, sanctions and end uses. Check local import and export rules and any store declarations separately. Obtain a qualified review before international distribution. No ECCN is assigned here.

- [EAR § 742.15, encryption items and publicly available source](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-742/section-742.15)
- [EAR § 740.17, License Exception ENC](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-740/section-740.17)
- [Apple export compliance](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance/)
- [OpenJDK licensing](https://openjdk.org/legal/gplv2+ce.html)

## Security decision

The smaller setup reduces the code delivered and removes separately bundled dependency updates. Runtime patching still matters. Standard primitives do not validate our application protocol. The application owns parsing, key binding, nonces, ordering, chunk assembly, error handling and cleanup. Interoperability tests check behavior, with no independent audit or certification. For sensitive deployment require independent review, authenticated first contact and a trusted processing environment. This design offers no per-message forward secrecy against compromise of the session decryption key and makes no post-quantum claim.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
