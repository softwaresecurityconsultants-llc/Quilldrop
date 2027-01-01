#!/usr/bin/env bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in xvfb-run Xvfb xauth dbus-run-session xfwm4 java javac; do
 command -v "$tool" >/dev/null || { echo "Install $tool for the Linux cross-window drag test." >&2; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
javac -d "$tmp" tests/DragSource.java
export QD_DRAG_CLASSES="$tmp"
export XDG_CONFIG_HOME="$tmp/config" XDG_CACHE_HOME="$tmp/cache"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
xvfb-run -a -s '-screen 0 1540x1100x24 -nolisten tcp' dbus-run-session -- bash -ec '
 unset WAYLAND_DISPLAY
 export XDG_CONFIG_HOME="$QD_DRAG_CLASSES/config" XDG_CACHE_HOME="$QD_DRAG_CLASSES/cache"
 xfwm4 --compositor=off >/dev/null 2>&1 &
 wm=$!
 trap "kill $wm 2>/dev/null || true" EXIT
 export QD_DRAG_DISPLAY="$DISPLAY" QD_DRAG_TEST=private-xvfb
 "$QD_TEST" methods'
