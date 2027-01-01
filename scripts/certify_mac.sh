#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Sourced only on macOS.
mac_formula(){
 local formula=$1 prefix
 if [[ $(uname -s) != Darwin ]] || ! command -v brew >/dev/null; then
  echo "Missing or incompatible $formula. Install it and retry." >&2
  exit 1
 fi
 prefix=$(brew --prefix "$formula")
 if [[ ! -d "$prefix/bin" ]]; then
  [[ ${QD_NO_INSTALL:-0} != 1 ]] || { echo "Missing $formula"; exit 1; }
  echo "Installing Homebrew $formula for certification"
  HOMEBREW_NO_AUTO_UPDATE=1 brew install "$formula"
 fi
 export PATH="$prefix/bin:$PATH"
}
platform_prepare(){
 case " $selection " in
  *" engine "*|*" thread "*)
   if ! openssl version 2>/dev/null | grep '^OpenSSL ' >/dev/null; then mac_formula openssl@3; fi ;;
 esac
 if [[ -f scripts/bootstrap.sh ]] && ! qd_java 2>/dev/null; then
  [[ ${QD_NO_INSTALL:-0} != 1 ]] || { echo "Install a JDK first."; exit 1; }
  mac_formula openjdk@21
  export JAVA_HOME="$(brew --prefix openjdk@21)/libexec/openjdk.jdk/Contents/Home"
  export PATH="$JAVA_HOME/bin:$PATH"
 fi
 if [[ $browser == yes && -z ${QD_CHROME:-} ]]; then
  local path
  for path in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" "/Applications/Chromium.app/Contents/MacOS/Chromium"; do
   if [[ -x "$path" ]]; then export QD_CHROME=$path; break; fi
  done
  if [[ -z ${QD_CHROME:-} ]]; then
   command -v brew >/dev/null || { echo "Install Google Chrome or set QD_CHROME." >&2; return 1; }
   [[ ${QD_NO_INSTALL:-0} != 1 ]] || { echo "Missing Chrome"; exit 1; }
   HOMEBREW_NO_AUTO_UPDATE=1 brew install --cask google-chrome
   export QD_CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
  fi
 fi
}
