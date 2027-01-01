#!/bin/bash
# SPDX-License-Identifier: MIT
# Git 2.38+. Build temporary trees without checking out or running other branches.
set -euo pipefail
[[ $# -ge 3 ]] || { echo "Usage: bash tests/manual-integration.sh MANUAL PREVIEW PAIRING [OTHER ...]" >&2; exit 2; }
resolve(){ git rev-parse --verify --end-of-options "$1^{commit}"; }
manual=$(resolve "$1")
shift
failed=0
for side in preview pairing; do
 case $side in preview) other=$1;; pairing) other=$2;; esac
 revision=$(resolve "$other")
 if git merge-tree --write-tree "$manual" "$revision" >/dev/null; then
   echo "PASS $side"
 else
   echo "FAIL $side"
   git merge-tree --write-tree "$manual" "$revision" || :
   failed=1
 fi
done
[[ $failed == 0 ]] || exit 1
current=$(resolve "$1")
shift
for ref in "$@" "$manual"; do
 next=$(resolve "$ref")
 if ! tree=$(git merge-tree --write-tree "$current" "$next"); then
   echo "FAIL combining $ref" >&2
   echo "$tree" >&2
   exit 1
 fi
 current=$(git -c user.name=Validation -c user.email=validation@example.invalid commit-tree "$tree" -p "$current" -p "$next" -m 'Temporary integration test')
done
once(){
 local count
 count=$(git show "$current:$1" | awk -v token="$2" 'index($0,token){n++}END{print n+0}')
 [[ $count == 1 ]] || { echo "Expected one $2 in $1, found $count" >&2; exit 1; }
}
for token in '--only automatic-ui' '--only methods' '--only direct --only thread'; do
 once .github/workflows/clean-build.yml "$token"
done
for id in dragMotionSetting dragMotion pairAdvice pairInfo review composer messageTime quilldropTerms; do
 once web/ui/index.html "id=\"$id\""
done
once tests/browser/setup.js 'Missing drag cue'
echo "PASS combined workflow and chat controls"
