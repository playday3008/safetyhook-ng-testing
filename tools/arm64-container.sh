#!/usr/bin/env bash
# Configures, builds and tests one linux-arm64-* preset in a Podman container.
#
#   tools/arm64-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. A linux-arm64-musl-* preset runs in the
# aarch64 Alpine image built from tools/musl.Containerfile: on an aarch64 host it builds and runs
# the tests, on any other host it only builds, under qemu-user, and tools/linux-vm.sh arm64-musl
# runs the tests. Every other preset cross-builds through tools/cross-container.sh and stops.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

if [[ $# -gt 0 && $1 != linux-arm64-* ]]; then
    echo "$0 runs the linux-arm64-* presets, not $1" >&2
    exit 2
fi
if [[ ${1-} == linux-arm64-musl-* ]]; then
    case $(uname -m) in
        aarch64 | arm64) mode="test" ;;
        *) mode="build" ;;
    esac
    shng_container_run arm64 localhost/shng-arm64-musl-build musl.Containerfile "$mode" "$@"
else
    exec "$(dirname "${BASH_SOURCE[0]}")/cross-container.sh" "$@"
fi
