#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
export MOCK_DIR=$(mktemp -d)
trap 'rm -rf "$MOCK_DIR"' EXIT
export PATH="$MOCK_DIR:$PATH"
cat >"$MOCK_DIR/gh" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $GH_HOST == github.com ]]
repo=softwaresecurityconsultants-llc/Quilldrop
echo "$1" >> "$MOCK_DIR/calls"
case "$1" in
 auth) [[ "$*" == 'auth status --hostname github.com' && ${STOP:-} != auth ]] ;;
 api)
   [[ $2 == --paginate && $3 == "repos/$repo/issues?state=all&per_page=100" ]]
   [[ $4 == --jq && $5 == *'pull_request == null'* ]]
   printf '%s\n' 'QD-26 · Original title' 'Earlier   issue' 'QD-280 · Other'
   [[ ${STOP:-} != api ]] ;;
 issue)
   [[ $2 == create && $3 == --repo && $4 == "$repo" && $5 == --title && $7 == --body-file && $8 == - ]]
   echo "$6" >> "$MOCK_DIR/created"
   cat > "$MOCK_DIR/${6%% *}"
   [[ ${STOP:-} != create ]] ;;
 *) exit 1 ;;
esac
MOCK
chmod +x "$MOCK_DIR/gh"
[[ $(command -v gh) == "$MOCK_DIR/gh" ]]
draft="$MOCK_DIR/test drafts.md"
cat > "$draft" <<'TEXT'
# Drafts
Private preamble
## QD-26 · Renamed
One
## QD-27 · earlier issue
Two
## QD-28 · New
Literal $(touch "$MOCK_DIR/unsafe")

### Acceptance checks

- [ ] Preserve every line.
## QD-29 · Another
Four
TEXT
run(){ bash scripts/publish-issues.sh "$@" "$draft"; }
reject(){ if run "$@" >/dev/null 2>&1; then echo "Unexpected success $*" >&2; exit 1; fi; }
reject --publish
reject --publish QD-30
reject --publish --check --all
run QD-28 > "$MOCK_DIR/out"
sed -n '/^Literal /,/^- \[ \] Preserve/p' "$draft" > "$MOCK_DIR/expected"
{ echo 'preview · github.com/softwaresecurityconsultants-llc/Quilldrop'
  echo 'QD-28 · New'
  cat "$MOCK_DIR/expected"
} > "$MOCK_DIR/preview"
diff -u "$MOCK_DIR/preview" "$MOCK_DIR/out"
[[ ! -e $MOCK_DIR/calls ]]
STOP=auth reject --publish --all
STOP=api reject --publish --all
run --check --all > "$MOCK_DIR/out"
[[ $(grep -c '^Skip existing' "$MOCK_DIR/out") == 2 && ! -e $MOCK_DIR/created ]]
STOP=create reject --publish --all
[[ $(wc -l < "$MOCK_DIR/created") == 1 ]]
: > "$MOCK_DIR/created"
run --publish --all >/dev/null
[[ $(cat "$MOCK_DIR/created") == "$(printf 'QD-28 · New\nQD-29 · Another')" ]]
diff -u "$MOCK_DIR/expected" "$MOCK_DIR/QD-28"
[[ ! -e $MOCK_DIR/unsafe ]]
echo '## QD-30 · Missing body' >> "$draft"
reject --publish --all
echo 'Text' >> "$draft"
printf '## QD-26 · Duplicate\nBody\n' >> "$draft"
reject --publish --all
printf '| QD-01 | Private |\n## QD-30 · Example\nBody\n' > "$draft"
reject --publish --all
[[ $(wc -l < "$MOCK_DIR/created") == 2 ]]
for path in .github/ISSUE_TEMPLATE/{bug_report,feature_request}.yml; do
  grep -q 'SECURITY.md' "$path"
  grep -q 'required: true' "$path"
  grep -Fxq "$path" crates/publisher/files.txt
done
grep -q 'docs/Issue-Management.md' README.md
grep -q -- '--publish' docs/Issue-Management.md
echo 'PASS issue publishing, privacy guidance and templates (mock GitHub)'
