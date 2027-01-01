#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
# Linux developer tests. No existing profile, account, or API key is used.
set -euo pipefail
exec bash certify.sh --preflight --profiles --cdp --setup --methods --installer --watcher --engine --trust --actions --thread --direct --codex --chat --legacy
