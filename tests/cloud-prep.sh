#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
prep=$PWD/scripts/cloud/prepare.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export TMPDIR=$tmp
for i in 1 2; do
  bash "$prep" | grep -Fx 'Quilldrop dependencies available'
  [[ -z $(ls -A "$tmp") ]]
done
mkdir "$tmp/bin"
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/java" <<'JAVA'
#!/bin/sh
exit 1
JAVA
cat > "$tmp/bin/apt-get" <<'APT'
#!/bin/sh
echo "$*" >> "$TMPDIR/apt-log"
if [ "$1" = install ]; then
  rm "$TMPDIR/bin/java"
fi
APT
chmod +x "$tmp/bin/"*
if bash "$prep" > "$tmp/out" 2>&1; then exit 1; fi
grep -q 'Java' "$tmp/out"
[[ ! -e $tmp/apt-log ]]
cat > "$tmp/bin/sudo" <<'SUDO'
#!/bin/sh
[ "$1" = -n ] || exit 1
shift
exec "$@"
SUDO
chmod +x "$tmp/bin/sudo"
bash "$prep" --install | grep -Fx 'Quilldrop dependencies available'
grep -Fx update "$tmp/apt-log"
grep -Fx 'install -y --no-install-recommends default-jdk-headless' "$tmp/apt-log"
bash "$prep" --install >/dev/null
[[ $(wc -l < "$tmp/apt-log") -eq 2 ]]
echo 'PASS dependency preparation'
