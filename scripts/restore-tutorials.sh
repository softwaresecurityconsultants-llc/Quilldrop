#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Usage: bash scripts/restore-tutorials.sh /path/to/verified/Quilldrop-0.5.70
set -euo pipefail
src=$(cd "${1:?Supply the full local source folder}" && pwd -P)
cd "$(dirname "$0")/.."
while read -r digest path; do
  [[ -f "$src/$path" && ! -L "$src/$path" && ! -L "$path" ]] || { echo "Check $path"; exit 1; }
  if [[ -e "$path" ]]; then
    echo "$digest  $path" | shasum -a 256 -c -
    continue
  fi
  mkdir -p "$(dirname "$path")"
  tmp=$(mktemp "./$path.XXXXXXXX")
  cat "$src/$path" > "$tmp"
  echo "$digest  $tmp" | shasum -a 256 -c -
  mv "$tmp" "$path"
done <<'ASSETS'
ecfedee971d65ad822e8c67562607eb743d83909b05ea6ae8862d6754abb70dd docs/video/all.mp4
a19e51174c435d548324a7ed63cb3388e272abefe2ff4ee42b5a0fcfd3af6594 docs/video/api.mp4
5ec3853f119a3aecbd844c22ef589085a8095670b32c5b7d35de3d63f1b487e8 docs/video/automatic.mp4
6eea307862c2fccbcd2d6b675bba7a7a37d380d6c0c3bab5b0069f0216cccfd9 docs/video/cdp.mp4
4595886c1d4a7460141d88fe0844ffb494ccfe8a8bfb22dc31c64aba40c30b52 docs/video/cli.mp4
82b424baa2568901de039710c5ccd528ad6f98904469cd484bd5f735a54ea56a docs/video/finish.mp4
f684f70bac06e77f99c592adba5f6846a498c42098c52c4ea61fa74fd7040746 docs/video/intro.mp4
3a69c8efadc1bc47c29300a6da067e5595f64e040e34eb2c957cb79350e4f86b docs/video/line.mp4
f3488e2d6df3e66154bce2a4fbabedd8170190f71386af11e8c4ca47dcdeae87 docs/video/login.mp4
65eb9dd491f8e9c8380abdbf90c25efcf9b693b8c61ee292371686ff3071ac29 docs/video/pairing.mp4
f83a543914aea79dc545d020294555278b25be25b042719ebfd60d088f6aa646 docs/video/projects.mp4
9541e7437d05ae61d55dbe5c27e1fb14617bc6b8a1ddbf7243b2571b99cbf952 docs/video/send.mp4
77835784632a81ec8ef4907560f361ff932d7af531da81864172df9b02b29c77 docs/video/tls.mp4
a6e31464e4e0cf3ccb08125d1bb1399d04f492d0441752488366684b710a14d8 docs/video/url.mp4
0f3a9b13b092a5d1f4a9d9bc1b1a8dcb3a7225c937a10e24a48b5bbe5b91f7dd docs/video/zip.mp4
ASSETS
echo "Verified tutorials."
