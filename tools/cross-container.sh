#!/usr/bin/env bash
# Configures and builds one glibc linux-arm64-*, linux-rv64-* or linux-arm32-* preset, or one
# linux-rv64-musl-* or linux-arm32-musl-* preset, in an x86_64 Podman container, which
# cross-builds it and stops; tools/linux-vm.sh runs the tests in a guest.
#
#   tools/cross-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. The image is built from
# tools/cross.Containerfile the first time it is missing.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

case ${1-} in
    linux-arm64-musl-*) ;;
    linux-arm64-* | linux-rv64-* | linux-arm32-*)
        shng_container_run amd64 localhost/shng-cross-build cross.Containerfile build "$@"
        ;;
esac
echo "$0 runs the linux-rv64-*, linux-arm32-* and glibc linux-arm64-* presets, not ${1-nothing}" >&2
exit 2
