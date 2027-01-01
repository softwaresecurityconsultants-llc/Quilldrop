#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Linux ]] || { echo "Linux receiver matrix requires /dev/shm"; exit 1; }
mkdir -p dist
report=dist/receiver-matrix.tsv
printf 'profile\tsuite\tresult\tseconds\n' > "$report"
# Restore the shipping assets even when a comparison fails.
trap 'bash scripts/build.sh --assets --receiver protected || exit 1' EXIT
for profile in source protected obfuscated unprotected; do
 echo "=== Receiver $profile ==="
 build=$profile
 if [[ $profile == source ]]; then
  build=protected
  QD_LOCAL_JAR=0 bash certify.sh --only setup --only direct --only thread
 else
  QD_LOCAL_JAR=1 QD_CERTIFY_RECEIVER=$profile bash certify.sh --only direct
 fi
 grep -Fq "\"profile\":\"$build\"" receiver-java/runtime-manifest.json
 awk -v p="$profile" 'NR>1 {print p "\t" $0}' dist/certification.tsv >> "$report"
done
cat "$report"
