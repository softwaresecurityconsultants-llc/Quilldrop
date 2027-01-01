#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Bash 3.2 compatible: receiver build profiles and deterministic provenance.
set -euo pipefail
root=$(CDPATH= cd "$(dirname "$0")/.." && pwd -P)
cd "$root"
profile=${QD_RECEIVER_PROFILE:-protected}
optional=0
while [ "$#" -gt 0 ];do
 case "$1" in
  --if-available) optional=1;shift ;;
  --profile) profile=${2:-};shift 2 ;;
  --tamper-protection) profile=protected;shift ;;
  --no-tamper-protection) profile=obfuscated;shift ;;
  *) echo 'Usage: scripts/obfuscate-receiver.sh [--profile protected|obfuscated|unprotected] [--if-available]' >&2;exit 2 ;;
 esac
done
case "$profile" in protected) protection=true;obfuscated=true;levels=1;;obfuscated) protection=false;obfuscated=true;levels=1;;unprotected) protection=false;obfuscated=false;levels=0;;*) echo 'Invalid receiver profile' >&2;exit 2;;esac
if [[ $(uname -s) == Linux ]];then
 # Reuse only a matching, current receiver. qd-assets independently checks every digest.
 manifest=receiver-java/runtime-manifest.json
 current_receiver(){
  [[ -r $manifest && -r protocol/receivers/01-java21/Receiver.jar ]] || return 1
  grep -Fq "\"profile\":\"$profile\"" "$manifest" || return 1
  local file digest
  for file in receiver-java/original/Receiver.java receiver-java/ReceiverObfuscator.java receiver-java/Obfuscation.java receiver-java/PackReceiver.java receiver-java/lib/asm{,-tree,-commons}.jar;do
   digest=$(sha256sum "$file") || return 1
   grep -Fq "\"$file\":\"${digest%% *}\"" "$manifest" || return 1
  done
  digest=$(sha256sum protocol/receivers/01-java21/Receiver.jar) || return 1
  grep -Fq "\"sha256\":\"${digest%% *}\"" "$manifest"
 }
 if [[ $optional == 1 ]] && current_receiver;then
  echo "Using verified inputs for $profile Receiver.jar"
  exit 0
 fi
 . scripts/certify_linux.sh
 linux_packages install jdk
fi
if [ -n "${JAVA_HOME:-}" ];then compiler="$JAVA_HOME/bin/javac";java_bin="$JAVA_HOME/bin/java";else compiler=javac;java_bin=java;fi
if ! command -v "$compiler" >/dev/null 2>&1;then
 if [ "$optional" = 1 ];then printf '%s\n' 'Using checked-in Receiver.jar; qd-assets verifies its profile and provenance.';exit 0;fi
 echo 'A full JDK 11+ is required to regenerate Receiver.jar.' >&2;exit 1
fi
mkdir -p receiver-java/build/runtime/classes receiver-java/build/cli-tool
if [ "$profile" = unprotected ];then
 # Preserve the original byte for byte; only the generated JAR copy tracks its runtime filename.
 sed 's/"Receiver.java"/"Receiver.jar"/g' receiver-java/original/Receiver.java >receiver-java/build/runtime/Receiver.java
else
 if [ "$profile" = protected ];then mode=--tamper-protection;else mode=--no-tamper-protection;fi
 bash receiver-java/obfuscate.sh receiver-java/original/Receiver.java receiver-java/build/runtime/Receiver.java --seed 42 --runtime-file Receiver.jar "$mode"
fi
classes=receiver-java/build/runtime/classes
for file in "$classes"/Receiver*.class;do if [ -f "$file" ];then rm "$file";fi;done
"$compiler" --release 11 -d "$classes" receiver-java/build/runtime/Receiver.java
"$compiler" --release 11 -d receiver-java/build/cli-tool receiver-java/PackReceiver.java
"$java_bin" -cp receiver-java/build/cli-tool PackReceiver "$classes" protocol/receivers/01-java21/Receiver.jar
sha(){ local result;if command -v sha256sum >/dev/null 2>&1;then result=$(sha256sum "$1");else result=$(shasum -a 256 "$1");fi;printf '%s\n' "${result%% *}"; }
{
 printf '{\n "schema":1, "javaRelease":11, "profile":"%s", "obfuscated":%s, "reflectionLevels":%s, "tamperProtection":%s,\n "inputs":{\n' "$profile" "$obfuscated" "$levels" "$protection"
 comma=''
 for file in receiver-java/original/Receiver.java receiver-java/ReceiverObfuscator.java receiver-java/Obfuscation.java receiver-java/PackReceiver.java receiver-java/lib/asm.jar receiver-java/lib/asm-tree.jar receiver-java/lib/asm-commons.jar;do
  printf '%s  "%s":"%s"' "$comma" "$file" "$(sha "$file")";comma=",
"
 done
 printf '\n },\n "output":{"path":"protocol/receivers/01-java21/Receiver.jar","sha256":"%s"}\n}\n' "$(sha protocol/receivers/01-java21/Receiver.jar)"
} >receiver-java/runtime-manifest.json
printf 'Receiver profile: %s; provenance recorded.\n' "$profile"
