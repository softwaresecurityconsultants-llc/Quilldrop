#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Sourced only on Linux. Collect prerequisites once, then check again after apt.
linux_need(){ command -v "$1" >/dev/null 2>&1 || linux_missing "$2"; }
linux_missing(){
 case " ${packages[*]-} " in *" $1 "*) ;; *) packages+=("$1");; esac
}
linux_probe(){
 local feature spec
 packages=()
 for feature in "$@"; do
  case "$feature" in
   rust) linux_need cc build-essential; linux_need curl curl
         [[ -s /etc/ssl/certs/ca-certificates.crt ]] || linux_missing ca-certificates ;;
   desktop)
    linux_need pkg-config pkg-config
    for spec in gtk+-3.0:libgtk-3-dev gdk-x11-3.0:libgtk-3-dev gdk-wayland-3.0:libgtk-3-dev \
      webkit2gtk-4.1:libwebkit2gtk-4.1-dev javascriptcoregtk-4.1:libjavascriptcoregtk-4.1-dev \
      libsoup-3.0:libsoup-3.0-dev ayatana-appindicator3-0.1:libayatana-appindicator3-dev dbus-1:libdbus-1-dev; do
     pkg-config --exists "${spec%:*}" 2>/dev/null || linux_missing "${spec#*:}"
    done ;;
   keys|runtime)
    linux_need secret-tool libsecret-tools
    linux_need dbus-run-session dbus-daemon
    if [[ $feature == keys || ! -e /usr/share/dbus-1/services/org.freedesktop.secrets.service ]]; then
     linux_need gnome-keyring-daemon gnome-keyring
    fi ;;
   jre)
    if ! java -version 2>&1 | awk -F'"' '/version "/ {ok=($2+0>=11)} END {exit !ok}'; then
     linux_missing default-jre-headless
    fi ;;
   jdk|drag)
    if ! java --list-modules 2>/dev/null | grep '^jdk.compiler@' >/dev/null ||
       ! javac -version 2>&1 | awk '$1=="javac" {ok=($2+0>=11)} END {exit !ok}'; then
     linux_missing default-jdk
    fi
    if [[ $feature == drag ]]; then
     java -XshowSettings:properties -version 2>&1 | awk '/java.home = /{sub(/^.*java.home = /,"");print}' | (read -r home && test -r "$home/lib/libawt_xawt.so") || linux_missing default-jdk
     linux_need xvfb-run xvfb; linux_need Xvfb xvfb; linux_need xauth xauth
     linux_need xfwm4 xfwm4; linux_need dbus-run-session dbus-daemon
    fi ;;
   openssl) linux_need openssl openssl ;;
   installer) linux_need openssl openssl; linux_need shasum libdigest-sha-perl ;;
   publisher-keys) linux_need script util-linux; linux_need tar tar ;;
   browser)
    if [[ -n ${QD_CHROME:-} && ! -x $QD_CHROME ]]; then echo "Invalid QD_CHROME: $QD_CHROME" >&2; return 1; fi
    if [[ -z ${QD_CHROME:-} ]] && ! command -v chromium google-chrome google-chrome-stable chromium-browser >/dev/null; then
     if grep -q '^ID=debian$' /etc/os-release; then linux_missing chromium
     elif grep -q '^ID=ubuntu$' /etc/os-release; then linux_missing chromium-browser
     else echo 'Install Chromium or Google Chrome and set QD_CHROME to its executable.' >&2; return 1; fi
    fi ;;
  esac
 done
}
linux_packages(){
 local mode=$1
 shift
 local -a packages
 if [[ -n ${JAVA_HOME:-} && -x $JAVA_HOME/bin/java && ${PATH%%:*} != "$JAVA_HOME/bin" ]];then
  export PATH="$JAVA_HOME/bin:$PATH"
 fi
 linux_probe "$@" || return 1
 if (( ${#packages[@]} == 0 )); then return 0; fi
 echo "Missing Linux packages: ${packages[*]}" >&2
 if [[ $mode == check ]]; then echo "On Debian or Ubuntu run: sudo apt-get install ${packages[*]}" >&2; fi
 if [[ $mode == check || ${QD_NO_INSTALL:-0} == 1 ]] || ! command -v apt-get >/dev/null; then return 1; fi
 if (( EUID )); then
  command -v sudo >/dev/null || { echo "Ask an administrator to install the listed packages." >&2; return 1; }
  sudo apt-get update || return 1
  sudo apt-get install --no-remove -y "${packages[@]}" || return 1
 else
  apt-get update || return 1
  apt-get install --no-remove -y "${packages[@]}" || return 1
 fi
 hash -r
 linux_probe "$@" || return 1
 if (( ${#packages[@]} )); then echo "Still missing or incompatible: ${packages[*]}. Check PATH and JAVA_HOME." >&2; return 1; fi
}
platform_prepare(){
 local features="" suite
 if [[ $build == yes || $package == yes ]]; then features="rust"; fi
 if [[ $browser == yes ]]; then features="$features browser"; fi
 if [[ $qa == yes ]]; then features="$features rust"; fi
 for suite in $selection; do
  case "$suite" in
   desktop) features="$features rust desktop" ;;
   pipe|projects|publisher) features="$features rust" ;;
   engine|thread|preflight) features="$features rust openssl" ;;
   keyring|publisher-keys) features="$features rust keys $suite" ;;
   installer) features="$features installer" ;;
   drag) features="$features drag" ;;
  esac
 done
 if [[ $jdk_tests == yes ]]; then features="$features jdk"; fi
 linux_packages install $features
 if [[ $browser == yes && -z ${QD_CHROME:-} ]]; then
  QD_CHROME=$(command -v chromium || command -v google-chrome || command -v google-chrome-stable || command -v chromium-browser)
  export QD_CHROME
 fi
}
