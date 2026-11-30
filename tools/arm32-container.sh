#!/usr/bin/env bash
# Configures, builds and tests one linux-arm32-* preset inside an armv7 Podman container, which
# runs under qemu-user on an x86 host.
#
#   tools/arm32-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. A linux-arm32-musl-* preset runs in the
# Alpine image built from tools/arm32-musl.Containerfile, every other one in the Debian image
# built from tools/arm32.Containerfile; each is built the first time it is missing.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

if [[ $# -gt 0 && $1 != linux-arm32-* ]]; then
    echo "$0 runs the linux-arm32-* presets, not $1" >&2
    exit 2
fi
export SHNG_CONTAINER_VARIANT=v7
if [[ ${1-} == linux-arm32-musl-* ]]; then
    shng_container_run arm localhost/shng-arm32-musl-build arm32-musl.Containerfile qemu "$@"
else
    shng_container_run arm localhost/shng-arm32-build arm32.Containerfile qemu "$@"
fi
