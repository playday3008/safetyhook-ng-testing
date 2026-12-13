# shellcheck shell=bash
# Sourced by the tools/*-container.sh runners. Defines shng_container_run, which configures,
# builds and tests one preset inside a Podman image, building the image the first time it is
# missing.
#
#   shng_container_run <arch> <image> <containerfile> <native|qemu> <preset> [debug|release] [ctest-args...]
#
# <arch> is Podman's --arch, <containerfile> is relative to tools/, and qemu marks a foreign-arch
# image that runs under qemu-user. The build lands in build/<preset> of this checkout.

shng_container_run() {
    local arch=$1 image=$2 containerfile=$3 emulation=$4
    shift 4
    local platform=(--arch "$arch")

    if [[ $# -lt 1 ]]; then
        echo "usage: $0 <preset> [debug|release] [ctest-args...]" >&2
        exit 2
    fi
    local preset=$1
    shift
    local config=debug
    if [[ $# -gt 0 && ( $1 == debug || $1 == release ) ]]; then
        config=$1
        shift
    fi

    local repo
    repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

    if ! podman image exists "$image"; then
        podman build "${platform[@]}" -t "$image" -f "$repo/tools/$containerfile" "$repo/tools"
    fi

    # SHNG_TEST_UNDER_QEMU tells the tests that they run under qemu-user (see
    # tests/test_threads_linux.cpp).
    # SHNG_NO_COMPILE_DB_LINK keeps build/compile_commands.json pointing at a host build: a
    # container's database names /src paths.
    local env=(-e SHNG_NO_COMPILE_DB_LINK=1)
    # A foreign-arch image runs natively on a host of its own architecture, such as an ARM64 CI
    # runner.
    case $arch:$(uname -m) in
        arm64:aarch64) emulation=native ;;
    esac
    if [[ -n ${SHNG_TEST_REQUIRE_HARDWARE+x} ]]; then
        env+=(-e SHNG_TEST_REQUIRE_HARDWARE)
    fi
    if [[ $emulation == qemu ]]; then
        env+=(-e SHNG_TEST_UNDER_QEMU=1)
    fi

    # keep-id maps the host user into the container, so build/ stays owned by them. The shared
    # SELinux label (:z) lets containers of several presets use the checkout at the same time.
    # Hardware breakpoints use perf_event_open, which the default seccomp profile passes only
    # with CAP_PERFMON, or, in the profile Ubuntu 26.04 ships (containers-common 0.66), only
    # with CAP_SYS_ADMIN. Both stay inside the container's user namespace.
    exec podman run --rm "${platform[@]}" --userns=keep-id \
        --cap-add=CAP_PERFMON --cap-add=CAP_SYS_ADMIN \
        -v "$repo":/src:z -w /src "${env[@]}" \
        "$image" \
        bash -euo pipefail -c '
            preset=$1 config=$2
            shift 2
            cmake --preset "$preset"
            cmake --build --preset "$preset-$config" -j "$(nproc)"
            ctest --preset "$preset-$config" "$@"
        ' bash "$preset" "$config" "$@"
}
