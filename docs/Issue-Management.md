# Issue management

Use [New issue](https://github.com/softwaresecurityconsultants-llc/Quilldrop/issues/new/choose) to report a bug or request a feature. Search closed and open issues first. For vulnerabilities, follow [the private reporting instructions](../SECURITY.md).

## Prepare public drafts

Maintainers can use Bash on macOS or Linux from the repository root. Keep drafts outside the checkout. Copy only reviewed public text into a separate UTF-8 Markdown file. Never pass a private tracker, session URLs, keys, account identifiers, messages or unredacted logs. Validation cannot detect every secret.

Each issue starts with a unique QD number, a middle dot and a title. Use at least two digits. The publisher ignores text before the first heading and sends everything after each heading up to the next one. Use level-three headings within bodies.

```markdown
## QD-26 · Add maintainer issue publishing tools

Provide an offline preview and a separate publishing command.

### Acceptance checks

- [ ] Confirm the default preview runs without GitHub credentials.
- [ ] Verify duplicate handling using the offline certification suite.
```

## Review and publish

Preview a selected issue offline. A single draft also works without an ID.

```bash
bash scripts/publish-issues.sh QD-26 ../drafts.md
```

For online checks, install [GitHub CLI](https://cli.github.com/) and use `gh auth login --hostname github.com`. Check the active account and review the output before publishing. Keep credentials in GitHub CLI.

```bash
bash scripts/publish-issues.sh --check QD-26 ../drafts.md
```

Only the following command creates a public issue in **softwaresecurityconsultants-llc/Quilldrop**.

```bash
bash scripts/publish-issues.sh --publish QD-26 ../drafts.md
```

Replace the ID with `--all` to select the whole file in any mode. Online modes check all pages of open and closed issues, excluding pull requests. They skip matching leading QD IDs and titles after removing a QD prefix and normalizing case and spacing. Check renamed or similar issues manually. The tool creates issues without labels and leaves existing issues unchanged.

Run one publisher at a time. Another writer can still create a duplicate during a run. On failure, review any issues already created, run `--check` again and retry the remaining drafts.

## Certification

Run `bash scripts/certify.sh --only issues` or directly run `bash tests/issues.sh`. The mock GitHub CLI handles every online operation. Both default platform plans and the clean build workflow include these checks.
