#!/bin/sh
# Builds and tests in a FreeBSD guest of the CI workflow, from the root of the checkout.
#
#   tools/freebsd-guest-test.sh amd64     build and test the x64, x86, shared and module presets
#   tools/freebsd-guest-test.sh aarch64   build and test freebsd-arm64-clang
#   tools/freebsd-guest-test.sh riscv64   test the cross-built freebsd-rv64-clang tree
#   tools/freebsd-guest-test.sh armv7     test the cross-built freebsd-arm32-clang tree as 32-bit
#                                         processes under the aarch64 guest's freebsd32 layer
#
# POSIX sh: the guests have no bash. The emulated guests leave out the cases in $own_entry and
# $own_trap, and run the [breakpoint] cases without them in place of
# breakpoint.hooks: they modify code another thread runs, which multi-threaded TCG can keep running
# as a stale translation (likely QEMU issue #4669) and no TCG models faithfully.
set -eu

own_entry="a return trap resumes from the thread's own entry, not the slot"
own_trap="a hook's own trap in flight is retried and never passed on"
# What ctest leaves out in the emulated guests (the shared test executable's cases carry its
# prefix), and the [breakpoint] cases they run instead of breakpoint.hooks and
# breakpoint.hooks.thumb.
left_out="^threads\.freebsd\$|^breakpoint\.hooks(\.thumb)?\$"
left_out="$left_out|^(shared\.)?($own_entry|$own_trap)\$"
# <name> quoted for a Catch test spec, where a comma or a backslash is syntax even between quotes
# and a quote ends the name.
catch_name() {
    printf '"%s"' "$(printf '%s' "$1" | sed 's/[\\,"]/\\&/g')"
}
# ctest's limit for the aggregates, from where tests/CMakeLists.txt sets it. The direct runs of
# them below get the same one.
limit=$(sed -n 's/^set(SHNG_AGGREGATE_TEST_TIMEOUT \([0-9]*\))$/\1/p' tests/CMakeLists.txt)
if [ -z "$limit" ]; then
    echo "tests/CMakeLists.txt sets no SHNG_AGGREGATE_TEST_TIMEOUT" >&2
    exit 1
fi
breakpoint_cases="[breakpoint]~$(catch_name "$own_entry")~$(catch_name "$own_trap")"

# Names the cases the emulated guests leave out.
note_left_out() {
    echo "left out under TCG: \"$own_entry\", \"$own_trap\"" >&2
}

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
    note_left_out
    ctest --preset freebsd-arm64-clang-debug -E "$left_out" || status=1
    "$tests/Debug/safetyhook-ng.tests" "[threads]" || status=1
    timeout "$limit" "$tests/Debug/safetyhook-ng.tests" "$breakpoint_cases" --durations yes ||
        status=1
    cmake --build --preset freebsd-arm64-clang-release || status=1
    ctest --preset freebsd-arm64-clang-release -R 'memory|threads' -E "$left_out" || status=1
    "$tests/Release/safetyhook-ng.tests" "[threads]" || status=1
    return "$status"
}

# The cross-built presets run from the build tree synced at the runner's path, the one they were
# configured with. Both guests run under TCG, which the tests' timing bounds allow for at a scale
# of 4.
riscv64() {
    export SHNG_TEST_TIME_SCALE="${SHNG_TEST_TIME_SCALE:-4}"
    status=0
    tests=build/freebsd-rv64-clang/tests
    note_left_out
    ctest --preset freebsd-rv64-clang-debug -E "$left_out" || status=1
    (cd "$tests" && Debug/safetyhook-ng.tests "[threads]") || status=1
    (cd "$tests" && timeout "$limit" Debug/safetyhook-ng.tests "$breakpoint_cases" \
        --durations yes) || status=1
    ctest --preset freebsd-rv64-clang-release -R 'memory|threads' -E "$left_out" || status=1
    (cd "$tests" && Release/safetyhook-ng.tests "[threads]") || status=1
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
    note_left_out
    ctest --preset freebsd-arm32-clang-debug -E "$left_out" || status=1
    (cd "$tests" && "$check" Debug/safetyhook-ng.tests "[threads]") || status=1
    (cd "$tests" && timeout "$limit" "$check" Debug/safetyhook-ng.tests "$breakpoint_cases" \
        --durations yes) || status=1
    # The Thumb run sets what ctest sets for breakpoint.hooks.thumb.
    (cd "$tests" && SHNG_TEST_BREAKPOINT_THUMB=1 timeout "$limit" "$check" \
        Debug/safetyhook-ng.tests "$breakpoint_cases" --durations yes) || status=1
    ctest --preset freebsd-arm32-clang-release -R 'memory|threads|^example\.' -E "$left_out" ||
        status=1
    (cd "$tests" && "$check" Release/safetyhook-ng.tests "[threads]") || status=1
    return "$status"
}

case ${1-} in
    amd64 | aarch64 | riscv64 | armv7) "$1" ;;
    *)
        echo "usage: $0 <amd64|aarch64|riscv64|armv7>" >&2
        exit 2
        ;;
esac
