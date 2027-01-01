# Save, open and delete a project

Use **Projects** in the footer. Select ▶ inside the panel for an offline [walkthrough](video/projects.mp4).

1. After preparing a message or receiving a reply, choose **Save Project**. Each save creates an independent snapshot with its own date, ID and key. Save again to include later messages.
2. Pick the date and ID and choose **Open Project**. The snapshot opens read-only. Closing the panel preserves your current draft and session. Reading an archive cannot restart the receiver.
3. Choose **Delete Project** and check the selected copy before confirming. Cancel leaves the copy intact. Permanent deletion removes its key first, then the file, and verifies absence. If removal is incomplete, check the folder and key store before acting. Other copies have separate keys.

Only the conversation URL and displayed message text are archived, including prepared messages that may never have been sent. Save attachments separately. Drafts, attachments and live pairing keys are excluded. Ending a chat does not delete saved projects.

The encrypted payload is limited to 16 MiB. Each file uses AES-256-GCM with a random 32-byte key, fresh nonce and authenticated project identifier. A random filename, file size and timestamps remain visible. Backups, plaintext exports, chat history and provider logs are outside this deletion process.

| Platform | Encrypted files | Project keys |
|---|---|---|
| macOS | ~/Library/Application Support/Quilldrop/Projects | Keychain generic passwords |
| Linux | ~/.local/share/Quilldrop/Projects | Desktop Secret Service via /usr/bin/secret-tool |

The service name is com.softwaresecurityconsultants.quilldrop.project.v1. Losing access to the key prevents decryption. Unlock the key store before retrying. The Linux provider requires libsecret-tools and an unlocked Secret Service collection. It passes key data on stdin. It never falls back to a plaintext file.

The desktop requires its own signing identity at startup. Quilldrop waits for the system to sign the invitation and setup before enabling the workspace. A rejected signing request, missing pinned key or inaccessible Trust folder blocks setup. Unlock the correct account and choose **Retry Keychain access**. The app does not ask for your password. A project uses a different key from both the signing identity and the publisher diagnostics recipient.

Project access is checked again on each operation. A file can still appear in the list when its key is unavailable. Open **Why did this happen?** after a failure. If you changed your account password, the system key store may still require its old password. Unlock it using the operating system. Do not reset it to troubleshoot a missing key.

Delete authenticates the snapshot again before requesting key removal. If the file, key or permissions changed, restore the original pair first. A wrong key and a modified encrypted file can give the same authentication error. A lost key cannot be recreated by saving again. Key removal and file removal are separate operations. If the key was removed but the file remains, inspect the residual encrypted file manually. A second deletion cannot authenticate without the key.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
