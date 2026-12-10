#!/usr/bin/env bash
# Runs one executable of a container preset (linux-arm64-*, linux-rv64-*, linux-arm32-*,
# linux-x64-musl-*, linux-x86-musl-*) inside its Podman container under qemu-user with a gdbstub, for a debugger on
# the host to attach to.
#
#   tools/debug-container.sh <preset> <executable> [args...]
#
# <executable> is a path relative to build/<preset>, such as tests/Debug/safetyhook-ng.tests or
# examples/Debug/safetyhook-ng.example.inline_hook. The preset must have been configured by its
# tools/*-container.sh runner, which also builds the image. The executable's target is built
# first, in the container, then started stopped at its first instruction, with the gdbstub
# published on 127.0.0.1:${SHNG_GDB_PORT:-1234}. "debug-container: ready" is printed once the
# stub listens; the script exits with the program's status.
#
# build/debug-container/program is pointed at the executable, so a debugger can load its symbols
# from a fixed path: in lldb, `target create build/debug-container/program`,
# `settings set target.source-map /src <checkout>`, `gdb-remote 127.0.0.1:1234`.
#
# The executable runs under the host's qemu-<arch>-static with -g, not through the binfmt
# handler. QEMU_GDB would be inherited by every process the program starts and make each of them
# wait on the same port; this way, a child (the tests re-run themselves for the death tests) runs
# undebugged. The library's own traps reach the debugger as SIGTRAP (SIGILL on ARM32) and must be
# passed on without stopping; .vscode/launch.json has the lldb commands.
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <preset> <executable> [args...]" >&2
    exit 2
fi
preset=$1 executable=$2
shift 2
port=${SHNG_GDB_PORT:-1234}

platform=() sysroot=
case $preset in
    linux-arm64-musl-*)
        platform=(--arch arm64) image=localhost/shng-arm64-musl-build qemu=qemu-aarch64-static
        runner=arm64-container.sh
        ;;
    linux-arm64-*)
        platform=(--arch amd64) image=localhost/shng-cross-build qemu=qemu-aarch64-static
        sysroot=/usr/aarch64-linux-gnu runner=cross-container.sh
        ;;
    linux-rv64-musl-*)
        platform=(--arch amd64) image=localhost/shng-cross-build qemu=qemu-riscv64-static
        sysroot=/opt/riscv64-lp64d--musl/riscv64-buildroot-linux-musl/sysroot
        runner=cross-container.sh
        ;;
    linux-rv64-*)
        platform=(--arch amd64) image=localhost/shng-cross-build qemu=qemu-riscv64-static
        sysroot=/usr/riscv64-linux-gnu runner=cross-container.sh
        ;;
    linux-arm32-musl-*)
        platform=(--arch amd64) image=localhost/shng-cross-build qemu=qemu-arm-static
        sysroot=/opt/armv7-eabihf--musl/arm-buildroot-linux-musleabihf/sysroot
        runner=cross-container.sh
        ;;
    linux-arm32-*)
        platform=(--arch amd64) image=localhost/shng-cross-build qemu=qemu-arm-static
        sysroot=/usr/arm-linux-gnueabihf runner=cross-container.sh
        ;;
    linux-x64-musl-*)
        platform=(--arch amd64) image=localhost/shng-musl-build qemu=qemu-x86_64-static
        runner=musl-container.sh
        ;;
    linux-x86-musl-*)
        platform=(--arch 386) image=localhost/shng-x86-musl-build qemu=qemu-i386-static
        runner=musl-container.sh
        ;;
    *)
        echo "debug-container: error: $preset is not a container preset" >&2
        exit 2
        ;;
esac

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
build=$repo/build/$preset

die() {
    echo "debug-container: error: $*" >&2
    exit 1
}

podman image exists "$image" || die "no image $image; run tools/$runner $preset first"
[[ -f $build/CMakeCache.txt ]] || die "$preset is not configured; run tools/$runner $preset first"
qemu_path=$(command -v "$qemu") || die "$qemu is not on PATH (Fedora: qemu-user-static)"
qemu_path=$(realpath "$qemu_path")

# tests/Debug/safetyhook-ng.tests: configuration Debug, target safetyhook-ng.tests.
config=$(basename "$(dirname "$executable")")
target=$(basename "$executable")
case $config in
    Debug | Release) ;;
    *) die "$executable is not under a Debug/ or Release/ output directory" ;;
esac
build_preset=$preset-${config,,}

mkdir -p "$repo/build/debug-container"
ln -sfn "../$preset/$executable" "$repo/build/debug-container/program"

name=shng-debug-$port
echo "debug-container: starting $preset/$executable, gdbstub on 127.0.0.1:$port"

# Same mounts and environment as container-run.sh, plus the host's static qemu. A cross-built
# program finds its dynamic loader, and so do the processes it starts, in the image's sysroot.
podman run --rm --replace --name "$name" "${platform[@]}" --userns=keep-id \
    -v "$repo":/src:z -v "$qemu_path":/usr/local/libexec/shng-qemu:ro -w /src \
    -e SHNG_NO_COMPILE_DB_LINK=1 -e SHNG_TEST_UNDER_QEMU=1 ${sysroot:+-e QEMU_LD_PREFIX="$sysroot"} \
    -p "127.0.0.1:$port:$port" \
    "$image" \
    bash -euo pipefail -c '
        build_preset=$1 target=$2 port=$3 sysroot=$4 program=$5
        shift 5
        cmake --build --preset "$build_preset" --target "$target"
        # A core dump of the guest lands next to the executable, not in the checkout root.
        cd "$(dirname "$program")"
        exec /usr/local/libexec/shng-qemu ${sysroot:+-L "$sysroot"} -g "$port" "$program" "$@"
    ' bash "$build_preset" "$target" "$port" "$sysroot" "/src/build/$preset/$executable" "$@" &
podman_pid=$!
trap 'podman rm -f -t 0 --ignore "$name" >/dev/null' INT TERM HUP

# The stub listens once qemu runs; probing the port with a connection would take the one the
# debugger needs, so read the container's socket table instead (state 0A is LISTEN).
port_hex=$(printf '%04X' "$port")
while kill -0 "$podman_pid" 2>/dev/null; do
    pid=$(podman inspect -f '{{.State.Pid}}' "$name" 2>/dev/null || true)
    if [[ -n $pid && $pid != 0 ]] &&
        grep -qs "^ *[0-9]*: [0-9A-F]*:$port_hex [0-9A-F]*:0000 0A" \
            "/proc/$pid/net/tcp" "/proc/$pid/net/tcp6"; then
        echo "debug-container: ready on 127.0.0.1:$port"
        break
    fi
    sleep 0.2
done

status=0
wait "$podman_pid" || status=$?
echo "debug-container: exited with status $status"
exit "$status"
