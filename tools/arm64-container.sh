#!/usr/bin/env bash
# Configures, builds and tests one linux-arm64-* preset inside an aarch64 Podman container,
# which runs under qemu-user on an x86 host.
#
#   tools/arm64-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. The image is built from
# tools/arm64.Containerfile, or tools/musl.Containerfile for linux-arm64-musl-*, the first time it
# is missing.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

if [[ ${1-} == linux-arm64-musl-* ]]; then
    shng_container_run arm64 localhost/shng-arm64-musl-build musl.Containerfile qemu "$@"
else
    shng_container_run arm64 localhost/shng-arm64-build arm64.Containerfile qemu "$@"
fi
