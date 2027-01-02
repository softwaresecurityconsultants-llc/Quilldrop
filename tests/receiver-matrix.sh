#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -s) == Linux ]] || { echo "Linux receiver matrix requires /dev/shm"; exit 1; }
# A clean CI checkout must stay free of generated receiver artifacts.
for path in receiver-java/build/runtime receiver-java/runtime-manifest.json protocol/receivers/01-java21/Receiver.jar; do
 if [[ ${CI:-} == true && -e $path ]]; then echo "Unexpected legacy receiver artifact: $path" >&2; exit 1; fi
done
bash tests/receiver-end.sh
bash certify.sh --only setup --only direct --only thread
