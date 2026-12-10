#!/usr/bin/env bash
# Configures, builds and tests one linux-arm32-* preset in a Podman container.
#
#   tools/arm32-container.sh <preset> [debug|release] [ctest-args...]
#
# Every linux-arm32-* preset, glibc or musl, cross-builds through tools/cross-container.sh.
set -euo pipefail

if [[ $# -gt 0 && $1 != linux-arm32-* ]]; then
    echo "$0 runs the linux-arm32-* presets, not $1" >&2
    exit 2
fi
exec "$(dirname "${BASH_SOURCE[0]}")/cross-container.sh" "$@"
