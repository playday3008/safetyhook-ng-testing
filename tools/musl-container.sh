#!/usr/bin/env bash
# Configures, builds and tests one linux-x64-musl-* or linux-x86-musl-* preset inside a native
# Alpine Podman container: x86_64 for x64, i386 for x86, which the x86_64 kernel runs without
# emulation.
#
#   tools/musl-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. The image is built from
# tools/musl.Containerfile the first time it is missing.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

case ${1-} in
    linux-x64-musl-*) shng_container_run amd64 localhost/shng-musl-build musl.Containerfile native "$@" ;;
    linux-x86-musl-*) shng_container_run 386 localhost/shng-x86-musl-build musl.Containerfile native "$@" ;;
    *)
        echo "$0 runs the linux-x64-musl-* and linux-x86-musl-* presets, not ${1-nothing}" >&2
        exit 2
        ;;
esac
