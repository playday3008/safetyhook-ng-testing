# shellcheck shell=bash
# Sourced by the tools/*-container.sh runners. Defines shng_container_run, which configures,
# builds and tests one preset inside a Podman image, building the image the first time it is
# missing.
#
#   shng_container_run <arch> <image> <containerfile> <test|build> <preset> [debug|release] [ctest-args...]
#
# <arch> is Podman's --arch and <containerfile> is relative to tools/. With test the container
# runs the tests too, and refuses an image of another architecture than the host's: its code
# would run under emulation, which the tests are not run under (use tools/linux-vm.sh). With
# build the container builds the preset and stops. The build lands in build/<preset> of this
# checkout.

shng_container_run() {
    local arch=$1 image=$2 containerfile=$3 mode=$4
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

    # The tools/linux-vm.sh guest that runs the preset: <arch>-<libc>.
    local guest=
    case $preset in
        linux-arm32-musl-*) guest=arm32-musl ;;
        linux-arm32-*) guest=arm32-glibc ;;
        linux-rv64-musl-*) guest=rv64-musl ;;
        linux-rv64-*) guest=rv64-glibc ;;
        linux-arm64-musl-*) guest=arm64-musl ;;
        linux-arm64-*) guest=arm64-glibc ;;
    esac
    local vm_command="run it on a host of that architecture"
    if [[ -n $guest ]]; then
        vm_command="tools/linux-vm.sh $guest $preset $config"
    fi

    local repo
    repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

    if [[ $mode == test ]]; then
        case $arch:$(uname -m) in
            amd64:x86_64 | 386:x86_64 | 386:i?86 | arm64:aarch64 | arm64:arm64) ;;
            *)
                echo "$0: the $arch image would run its tests under emulation on this $(uname -m) host; use: $vm_command" >&2
                exit 2
                ;;
        esac
    fi

    if ! podman image exists "$image"; then
        podman build "${platform[@]}" -t "$image" -f "$repo/tools/$containerfile" "$repo/tools"
    fi

    # SHNG_NO_COMPILE_DB_LINK keeps build/compile_commands.json pointing at a host build: a
    # container's database names /src paths.
    local env=(-e SHNG_NO_COMPILE_DB_LINK=1)
    if [[ -n ${SHNG_TEST_REQUIRE_HARDWARE+x} ]]; then
        env+=(-e SHNG_TEST_REQUIRE_HARDWARE)
    fi
    if [[ -n ${SHNG_TEST_TIME_SCALE+x} ]]; then
        env+=(-e SHNG_TEST_TIME_SCALE)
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
            preset=$1 config=$2 mode=$3 vm_command=$4
            shift 4
            cmake --preset "$preset"
            cmake --build --preset "$preset-$config" -j "$(nproc)"
            if [[ $mode == test ]]; then
                ctest --preset "$preset-$config" "$@"
            else
                echo "built $preset-$config; run its tests with: $vm_command"
            fi
        ' bash "$preset" "$config" "$mode" "$vm_command" "$@"
}
