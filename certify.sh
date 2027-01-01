#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Preserve the original command from the project root.
set -eu
# Live verification requires a signed-in browser on a trusted connection.
if [[ $# == 0 ]]; then
 echo "Local tests use disposable profiles. No login, live chat or upload is required."
 echo "For a live check, use Automatic > Chrome > Sign-in test > Test Chrome sign-in in Quilldrop on a trusted network."
fi
exec /bin/bash "$(dirname "$0")/scripts/certify.sh" "$@"
