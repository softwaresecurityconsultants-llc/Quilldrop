#!/bin/bash
# Copyright (c) 2026 Software Security Consultants, LLC.
# SPDX-License-Identifier: MIT
set -eu
cd "$(dirname "$0")/.."
exec bash certify.sh --thread --java
