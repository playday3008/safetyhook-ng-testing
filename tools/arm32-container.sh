#!/usr/bin/env bash
# Configures, builds and tests one linux-arm32-* preset in a Podman container.
#
#   tools/arm32-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. A linux-arm32-musl-* preset runs in the
# armv7 Alpine image built from tools/arm32-musl.Containerfile, under qemu-user on an x86 host;
# every other one cross-builds through tools/cross-container.sh.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

if [[ $# -gt 0 && $1 != linux-arm32-* ]]; then
    echo "$0 runs the linux-arm32-* presets, not $1" >&2
    exit 2
fi
if [[ ${1-} == linux-arm32-musl-* ]]; then
    export SHNG_CONTAINER_VARIANT=v7
    shng_container_run arm localhost/shng-arm32-musl-build arm32-musl.Containerfile qemu "$@"
else
    exec "$(dirname "${BASH_SOURCE[0]}")/cross-container.sh" "$@"
fi
