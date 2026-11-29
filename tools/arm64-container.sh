#!/usr/bin/env bash
# Configures, builds and tests one linux-arm64-* preset inside an aarch64 Podman container,
# which runs under qemu-user on an x86 host.
#
#   tools/arm64-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. The image is built from
# tools/arm64.Containerfile the first time it is missing.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <preset> [debug|release] [ctest-args...]" >&2
    exit 2
fi
preset=$1
shift
config=debug
if [[ $# -gt 0 && ( $1 == debug || $1 == release ) ]]; then
    config=$1
    shift
fi

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image=localhost/shng-arm64-build

if ! podman image exists "$image"; then
    podman build --arch arm64 -t "$image" -f "$repo/tools/arm64.Containerfile" "$repo/tools"
fi

# keep-id maps the host user into the container, so build/ stays owned by them.
# SHNG_TEST_UNDER_QEMU tells the tests that they run under qemu-user (see
# tests/test_threads_linux.cpp).
exec podman run --rm --arch arm64 --userns=keep-id \
    -v "$repo":/src:Z -w /src -e SHNG_TEST_UNDER_QEMU=1 \
    "$image" \
    bash -euo pipefail -c '
        preset=$1 config=$2
        shift 2
        cmake --preset "$preset"
        cmake --build --preset "$preset-$config" -j "$(nproc)"
        ctest --preset "$preset-$config" "$@"
    ' bash "$preset" "$config" "$@"
