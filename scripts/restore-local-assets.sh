#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Usage: bash scripts/restore-local-assets.sh /path/to/verified/Quilldrop-0.5.70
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
871699f47b8a7988177102a39cd8650eb961772917a68679d4d931bbc75ab6a7 crates/desktop/icons/icon.ico
eb62efc86a19418368b0b01f8220e4c3c85cb403776e6422f6d031e999684f29 crates/desktop/icons/icon.png
1bed859c9fc70f80bf0e5d0fd51fd644bb79b5e154a6f2baef3fcf9321a71148 crates/preflight/certs/leaf.der
1dfc1605fbad358d8bc844f76d15203fac9ca5c1a79fd4857ffaf2864fbebf96 crates/preflight/certs/we1x.der
cd35c226ceceafaeb2bbd29b947aec08e3a1206f7ca4c8a5e2f48605bde29740 docs/Key-substitution.png
4463b634a6624a7134403e7fe98ca6566a591e77991785c8bbc531d76e2679cd docs/Message-flow.png
ecfedee971d65ad822e8c67562607eb743d83909b05ea6ae8862d6754abb70dd docs/video/all.mp4
5872ac234f953b0f4ebd69f6f6b1174a7cea6fd07c436b28530a665f34bcf31f docs/video/api-chat.png
1d37b8b16228d70f30d713fc2ecd1ea83857db7867e29d15e2c8e632ba6facfd docs/video/api.gif
a19e51174c435d548324a7ed63cb3388e272abefe2ff4ee42b5a0fcfd3af6594 docs/video/api.mp4
5ec3853f119a3aecbd844c22ef589085a8095670b32c5b7d35de3d63f1b487e8 docs/video/automatic.mp4
be296d41df0ef2ef7709bdea7a256b571e1a95829c2409d000650078cad5c31b docs/video/cdp.gif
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
30bf455c2ffda8051bb4eee43f26919526eee818563b05994289e6f62b2426c7 protocol/receivers/01-java21/Receiver.jar
3301a1c1cb4c59fcc5292648dac1d7c5aed4c0f067dfbe88873b8cdfe77404f4 receiver-java/lib/asm-commons.jar
14b7880cb7c85eed101e2710432fc3ffb83275532a6a894dc4c4095d49ad59f1 receiver-java/lib/asm-tree.jar
876eab6a83daecad5ca67eb9fcabb063c97b5aeb8cf1fca7a989ecde17522051 receiver-java/lib/asm.jar
47e700ccb0fdb9e27c5241353f8161938f4e53c3561dd35e063c5fe88dc3349b receiver-java/lib/jacoco-agent.jar
8f748683833d4dc4d72cea5d6b43f49344687b831e0582c97bcb9b984e3de0a3 receiver-java/lib/jacoco-cli.jar
329bd10288875a74d04c9ca6b7c9889c265ddf87b21a9ea42a7f7392f391472a receiver-java/lib/junit.jar
dafe38608d0eb77ecb0ed84208407e578e6888495bb5e78dcdff3550b9020fa5 web/ui/company-name.gif
146706349eba7d6bb43e2e6ba326423a5eb882532251ab0d2cf6da7f75ae5c09 crates/desktop/web/index.html
ASSETS
echo "Verified all local assets."
