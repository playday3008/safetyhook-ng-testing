#!/bin/sh
# Builds and tests in a FreeBSD guest of the CI workflow, from the root of the checkout.
#
#   tools/freebsd-guest-test.sh amd64     build and test the x64, x86, shared and module presets
#   tools/freebsd-guest-test.sh aarch64   build and test freebsd-arm64-clang
#   tools/freebsd-guest-test.sh riscv64   test the cross-built freebsd-rv64-clang tree
#   tools/freebsd-guest-test.sh armv7     test the cross-built freebsd-arm32-clang tree as 32-bit
#                                         processes under the aarch64 guest's freebsd32 layer
#
# POSIX sh: the guests have no bash. Emulated guest CPU starvation makes the timing test case in
# $slow fail rather than the code under test, so the emulated guests leave it out of every run,
# and threads.freebsd runs without it; the amd64 guest runs it.
set -eu

slow='signal_stop freezes more threads than the kernel queues signals for'

amd64() {
    status=0
    for preset in freebsd-x64-clang-debug freebsd-x64-clang-release freebsd-x86-clang-debug \
        freebsd-x86-clang-release freebsd-x64-clang-shared-debug freebsd-x64-clang-module-debug; do
        configure=${preset%-debug}
        configure=${configure%-release}
        cmake --preset "$configure" || status=1
        cmake --build --preset "$preset" || status=1
        ctest --preset "$preset" || status=1
        if [ "$preset" = freebsd-x64-clang-shared-debug ]; then
            tools/check-exports.sh build/"$configure"/lib/*/libsafetyhook-ng.so || status=1
        fi
    done
    return "$status"
}

# The aarch64 guest runs under TCG on the x86_64 runner, which the tests' timing bounds allow for
# at a scale of 4.
aarch64() {
    export SHNG_TEST_TIME_SCALE="${SHNG_TEST_TIME_SCALE:-4}"
    status=0
    tests=build/freebsd-arm64-clang/tests
    cmake --preset freebsd-arm64-clang || status=1
    cmake --build --preset freebsd-arm64-clang-debug || status=1
    ctest --preset freebsd-arm64-clang-debug -E "^threads\.freebsd\$|$slow" || status=1
    "$tests/Debug/safetyhook-ng.tests" "[threads]~\"$slow\"" || status=1
    cmake --build --preset freebsd-arm64-clang-release || status=1
    ctest --preset freebsd-arm64-clang-release -R 'memory|threads' -E "^threads\.freebsd\$|$slow" ||
        status=1
    "$tests/Release/safetyhook-ng.tests" "[threads]~\"$slow\"" || status=1
    return "$status"
}

# The cross-built presets run from the build tree synced at the runner's path, the one they were
# configured with. Both guests run under TCG, which the tests' timing bounds allow for at a scale
# of 4.
riscv64() {
    export SHNG_TEST_TIME_SCALE="${SHNG_TEST_TIME_SCALE:-4}"
    status=0
    tests=build/freebsd-rv64-clang/tests
    ctest --preset freebsd-rv64-clang-debug -E "^threads\.freebsd\$|$slow" || status=1
    (cd "$tests" && Debug/safetyhook-ng.tests "[threads]~\"$slow\"") || status=1
    ctest --preset freebsd-rv64-clang-release -R 'memory|threads' -E "^threads\.freebsd\$|$slow" ||
        status=1
    (cd "$tests" && Release/safetyhook-ng.tests "[threads]~\"$slow\"") || status=1
    return "$status"
}

# The freebsd-arm32 presets run every test through tools/check-completion.sh, which the run of the
# [threads] cases outside ctest uses too: an arm64 kernel can end a 32-bit process with exit(0).
armv7() {
    sysctl -n kern.supported_archs | grep -qw armv7
    test -x /libexec/ld-elf32.so.1
    export SHNG_TEST_TIME_SCALE="${SHNG_TEST_TIME_SCALE:-4}"
    check=$PWD/tools/check-completion.sh
    tests=build/freebsd-arm32-clang/tests
    status=0
    ctest --preset freebsd-arm32-clang-debug -E "^threads\.freebsd\$|$slow" || status=1
    (cd "$tests" && "$check" Debug/safetyhook-ng.tests "[threads]~\"$slow\"") || status=1
    ctest --preset freebsd-arm32-clang-release -R 'memory|threads|^example\.' \
        -E "^threads\.freebsd\$|$slow" || status=1
    (cd "$tests" && "$check" Release/safetyhook-ng.tests "[threads]~\"$slow\"") || status=1
    return "$status"
}

case ${1-} in
    amd64 | aarch64 | riscv64 | armv7) "$1" ;;
    *)
        echo "usage: $0 <amd64|aarch64|riscv64|armv7>" >&2
        exit 2
        ;;
esac
