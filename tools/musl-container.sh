#!/usr/bin/env bash
# Configures, builds and tests one linux-x64-musl-* preset inside a native x86_64 Alpine
# Podman container.
#
#   tools/musl-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. The image is built from
# tools/musl.Containerfile the first time it is missing.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

if [[ $# -gt 0 && $1 != linux-x64-musl-* ]]; then
    echo "$0 runs the linux-x64-musl-* presets, not $1" >&2
    exit 2
fi
shng_container_run amd64 localhost/shng-musl-build musl.Containerfile native "$@"
