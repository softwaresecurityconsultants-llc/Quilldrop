#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/bootstrap.sh
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
cd "$sandbox"
export QD_CACHE="$sandbox/cache" QD_OFFLINE=1
mkdir cache
printf 'verified' > input
sha=$(qd_digest input)
fetch(){ qd_fetch lib/input "$sha" https://example.invalid/fixture; }
reject(){ if fetch; then echo 'Unexpected acceptance' >&2; exit 1; fi; }
reject
echo corrupt > "cache/$sha"
reject
[[ ! -e lib/input ]]
cp input "cache/$sha"
fetch
cmp lib/input input
echo corrupt > lib/input
reject
grep -qx corrupt lib/input
mv lib/input lib/old
ln -s ../input lib/input
reject
echo 'PASS missing, corrupt, verified, modified and symlink inputs'

# Check version handling without relying on the host JDK.
(
 mkdir -p "test jdk/bin"
 export JAVA_HOME="$PWD/test jdk"
 for tool in java javac; do
   printf '%s\n' '#!/bin/bash' 'echo "javac ${VERSION}.0"' > "$JAVA_HOME/bin/$tool"
   chmod +x "$JAVA_HOME/bin/$tool"
 done
 cat > "$JAVA_HOME/bin/java" <<'JAVA'
#!/bin/bash
if [[ $1 == --list-modules ]]; then echo "jdk.compiler@$VERSION"; else echo "openjdk version \"$VERSION.0\""; fi
JAVA
 for VERSION in 11 21; do export VERSION; qd_java; done
 export VERSION=8
 if qd_java 2>/dev/null; then exit 1; fi
 export VERSION=21
 chmod -x "$JAVA_HOME/bin/javac"
 if qd_java 2>/dev/null; then exit 1; fi
 echo 'PASS JDK 11 and 21, older Java and missing compiler checks'
)
