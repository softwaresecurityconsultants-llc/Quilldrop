#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run from a full Git checkout. Git 2.38+ creates temporary trees without checking out PR code.
set -euo pipefail
if [[ $# != 4 ]]; then
 echo "Usage: bash tests/receiver-integration.sh RECEIVER PREVIEW PAIRING MANUAL" >&2
 exit 2
fi
receiver=$(git rev-parse --verify --end-of-options "$1^{commit}")
failed=0
check_merge(){
 local other label tree output path needle text
 label=$1
 other=$(git rev-parse --verify --end-of-options "$2^{commit}")
 shift 2
 if ! output=$(git merge-tree --write-tree "$receiver" "$other"); then
   echo "FAIL $label"
   echo "$output" >&2
   failed=1
   return
 fi
 tree=${output%%$'\n'*}
 while [[ $# -gt 0 ]]; do
   path=$1
   needle=$2
   shift 2
   text=$(git show "$tree:$path")
   if [[ $text != *"$needle"* ]]; then
     echo "FAIL $label missing $needle in $path" >&2
     failed=1
     return
   fi
 done
 echo "PASS $label"
}
ci=.github/workflows/clean-build.yml
js=web/ui/chat.js
setup=tests/browser/setup.js
check_merge preview "$2" "$ci" 'bash tests/receiver-matrix.sh' "$ci" '--only direct --only thread' "$ci" '--only automatic-ui'
check_merge pairing "$3" "$js" 'showTabHint(check,provider===manualBrowserProvider)' "$js" 'showPairHelp(s,check);' "$js" 'resetPairHelp();' "$js" "if(\$('tabGuide').open)\$('tabGuide').close()"
check_merge manual "$4" "$ci" 'bash tests/receiver-matrix.sh' "$ci" '--only methods' "$setup" 'Missing drag cue' "$setup" "await click('#showTabs')"
exit "$failed"
