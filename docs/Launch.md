# Launch plan for a free Mac utility

## Release gates

Start with a private Codex Cloud pilot. Require a successful live final build pairing, two replies, multipart input, signed end, setup removal and project recovery on both Mac architectures. Test rejection on ordinary chat and on a workspace without a private preview. Confirm version upgrade preserves existing Keychain access. Confirm first-run help and screenshots use only synthetic material. Finish the [license review](Release-review.md) before sharing source publicly.

For direct distribution use [Developer ID and notarization](Publishing.md). For the Mac App Store, [enroll with Apple](https://developer.apple.com/programs/enroll/) under the appropriate legal entity. The app price can be free even if program membership costs money. Register the final bundle identifier before launch. The current developer identifier and local installer are for testing.

Create a separate signed sandboxed store target. Use user-granted folder access, security-scoped bookmarks where needed, and outgoing networking entitlement. Recheck Downloads, Trash, drag, Keychain groups, app container migration, offline video and project recovery. Exclude operator tools and any local source installer from the store product. Review [Apple guidelines](https://developer.apple.com/app-store/review/guidelines/) including 2.5.2. Explain that Java source is sent to a remote workspace and never executed by the Mac app. Disclose the manual steps, required third-party access, visible metadata, retention limits, crypto and export answers. Provide reviewers a usable test flow and appropriate access. Prepare privacy and support URLs, synthetic screenshots and a beta before requesting review. Approval is unconfirmed.

## Draft listing

**Name** Quilldrop

**Subtitle** Encrypted files for AI chats

**Keywords** encryption,attachments,developer,workflow,receipts,keychain,transfer,verification,privacy

**Description**

Prepare an encrypted message on your Mac. Drag it into a compatible Codex Cloud chat and open the verified reply in Quilldrop. Follow the built-in walkthrough to pair a session, exchange files and request a signed cleanup receipt. Save text snapshots locally with a separate key for each project.

Requires a compatible Codex Cloud workspace with a private preview, Linux shell and Java source execution. Regular ChatGPT chat alone is insufficient. The receiving service reads the content and may retain it. Cleanup does not erase conversation history, logs or backups. Quilldrop is an independent product of Software Security Consultants, LLC.

## Marketing experiments after acceptance

Show three screens with captions “Check your workspace,” “Send an encrypted file,” and “Review cleanup.” Use a short demo with sample data. Start with a small invited developer cohort. Compare two ad headlines, “Verify each file you exchange” and “Get a signed cleanup receipt.” Measure completed pairings and user-reported confusion before spending on acquisition. Avoid claims of anonymity, permanent erasure, platform endorsement or protection from the recipient. Confirm trademark permission before using third-party names in ads or metadata. Nothing has been submitted, published or advertised.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
