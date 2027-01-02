#!/bin/bash
# SPDX-License-Identifier: MIT
# Linux only. Use an isolated sender and the production Java receiver.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
store=$(mktemp -d /dev/shm/qd-end.XXXXXXXX)
trap 'chmod -R u+rwX "$store" 2>/dev/null || true; rm -rf -- "$store" "$work"' EXIT
javac --release 11 -d "$work" receiver-java/original/Receiver.java receiver-java/tests/ReceiverFixture.java
fixture(){ java -cp "$work" ReceiverFixture "$@"; }
send(){ printf '%s\n' "$1" >&"$input"; IFS= read -rt 30 line <&"$output"; }
for mode in missing retry swapped replaced unrelated permission receipt eof shutdown; do
 mkdir "$work/$mode" "$store/$mode"
 cd "$work/$mode"
 fingerprint=$(fixture init "$store/$mode")
 coproc SESSION { exec java -cp "$work" Receiver pair "$fingerprint" 2>errors; }
 pid=$SESSION_PID
 # Use the coprocess descriptors directly so closing stdin delivers EOF.
 input=${SESSION[1]}
 output=${SESSION[0]}
 IFS= read -rt 30 line <&"$output"
 [[ $line == '{"ready":true}' ]]
 roots=("$store/$mode"/quilldrop-*)
 root=${roots[0]}
 [[ -d $root ]]
 prefix=${fingerprint:0:16}
 receipt=Quilldrop-${prefix,,}-cleanup.asc
 if [[ $mode == eof || $mode == shutdown ]]; then
  if [[ $mode == shutdown ]]; then
   kill -TERM "$pid"
   wait "$pid" && exit 1
  else
   exec {input}>&-
   wait "$pid"
  fi
  [[ ! -e $root && ! -e $receipt && ! -s errors ]]
 else
  send '{"op":"end","path":"private-missing.asc"}'
  [[ $line == '{"error":"END_REJECTED"}' && -d $root ]]
  fixture end
  printf invalid >bad.asc
  send '{"op":"end","path":"bad.asc"}'
  [[ $line == '{"error":"END_REJECTED"}' && -d $root && ! -e $receipt ]]
  expected=CLEANUP_FAILED
  case $mode in
   missing|permission|swapped|retry)
    fixture request
    send '{"op":"open","paths":["request.asc"]}'
    first=("$root"/*)
    [[ -d ${first[0]} ]]
    fixture batch
    send '{"op":"open","paths":["batch.asc"]}'
    staged=("$root"/*/1-a.txt)
    [[ $(cat "${staged[0]}") == abc ]]
    if [[ $mode == missing ]]; then
     rm -- "${staged[0]}"
    elif [[ $mode == swapped ]]; then
     mv "${staged[0]}" original
     ln -s "$PWD/original" "${staged[0]}"
    else
     folder=${staged[0]%/*}
     chmod 500 "$folder"
     if [[ $mode == retry ]]; then
      ref=${folder##*/}
      send "{\"op\":\"reply\",\"id\":\"$ref\",\"text\":\"first\"}"
      [[ $line == '{"error":"REPLY_CLEANUP_PENDING"}' ]]
      reply=Quilldrop-${prefix,,}-reply-0002.1.asc
      cp "$reply" saved
      send '{"op":"resume"}'
      [[ $line == *"\"cleanupPending\":[\"$ref\"]"* ]]
      send '{"op":"open","paths":["batch.asc"]}'
      [[ $line == '{"error":"REPLY_CLEANUP_PENDING"}' ]]
      chmod 700 "$folder"
      send "{\"op\":\"reply\",\"id\":\"$ref\"}"
      [[ $line == *'"report"'* && ! -e $folder ]]
      cmp saved "$reply"
      send '{"op":"resume"}'
      [[ $line != *cleanupPending* ]]
     fi
    fi ;;
   replaced) mv "$root" "$root-old"; mkdir "$root"; echo keep >"$root/other" ;;
   unrelated) echo keep >"$root/other" ;;
   receipt) echo keep >"$receipt"; expected=RECEIPT_WRITE_FAILED ;;
  esac
  send '{"op":"end","path":"end.asc"}'
  if [[ $mode == missing || $mode == retry ]]; then
   wait "$pid"
   [[ $line == '{"ended":true}' && ! -e $root && -s $receipt ]]
   fixture verify "$receipt" cleanup | grep -q '"removed":true'
  else
   if wait "$pid"; then exit 1; fi
   [[ $line == "{\"error\":\"$expected\"}" ]]
   if [[ $mode == receipt ]]; then
    [[ ! -e $root && $(cat "$receipt") == keep ]]
   else
    [[ ! -e $receipt ]]
    if [[ $mode == swapped ]]; then
     [[ -L ${staged[0]} && $(cat original) == abc && ! -e ${first[0]} ]]
    elif [[ $mode == permission ]]; then
     [[ ! -e ${first[0]} && -f ${staged[0]} ]]
    else
     [[ $(cat "$root/other") == keep ]]
    fi
   fi
  fi
  [[ ! -s errors ]]
 fi
 echo "PASS receiver end · $mode"
done
