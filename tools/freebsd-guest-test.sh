#!/bin/sh
# Builds and tests in a FreeBSD guest of the CI workflow, from the root of the checkout.
#
#   tools/freebsd-guest-test.sh amd64     build and test the x64, x86, shared and module presets
#   tools/freebsd-guest-test.sh aarch64   build and test freebsd-arm64-clang
#   tools/freebsd-guest-test.sh riscv64   test the cross-built freebsd-rv64-clang tree
#   tools/freebsd-guest-test.sh armv7     test the cross-built freebsd-arm32-clang tree as 32-bit
#                                         processes under the aarch64 guest's freebsd32 layer
#
# POSIX sh: the guests have no bash. Emulated guest CPU starvation makes the timing test cases in
# $slow (and, on armv7, $malloc) fail rather than the code under test, so the emulated guests leave
# them out of every run, and threads.freebsd runs without them; the amd64 guest runs them.
set -eu

slow='signal_stop freezes more threads than the kernel queues signals for'
malloc='signal_stop no deadlock with malloc-hammering threads'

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

aarch64() {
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

riscv64() {
    status=0
    build=build/freebsd-rv64-clang
    ctest --test-dir "$build" -C Debug --output-on-failure --no-tests=error \
        -E "^threads\.freebsd\$|$slow" || status=1
    "$build/tests/Debug/safetyhook-ng.tests" "[threads]~\"$slow\"" || status=1
    ctest --test-dir "$build" -C Release --output-on-failure --no-tests=error -R 'memory|threads' \
        -E "^threads\.freebsd\$|$slow" || status=1
    "$build/tests/Release/safetyhook-ng.tests" "[threads]~\"$slow\"" || status=1
    return "$status"
}

# An arm64 kernel ends a 32-bit process with exit(0) when it refuses the signal context at
# sigreturn, which a freeze that lands a thread in a Thumb IT block provokes. A zero status
# therefore proves nothing for a Catch binary: its closing summary must be there.
catch_run() {
    out=$(mktemp)
    {
        r=0
        "$@" || r=$?
        echo "$r" >"$out.rc"
    } 2>&1 | tee "$out"
    rc=$(cat "$out.rc")
    if [ "$rc" -eq 0 ] && ! grep -qE '^(All tests passed|test cases:)' "$out"; then
        echo "no Catch summary in the output; the test binary ended early"
        rc=1
    fi
    rm -f "$out" "$out.rc"
    return "$rc"
}

# Prints each add_test of the build tree's tests/ directory for a configuration: the name, the
# executable and each argument, separated by 0x1f. Discovered Catch cases are left out; the whole
# binary covers them.
write_aggregates_script() {
    cat >/tmp/aggregates.cmake <<'EOF'
set(CTEST_CONFIGURATION_TYPE "${config}")
string(ASCII 31 sep)
function(add_test name)
    if(NOT "${ARGV1}" STREQUAL "NOT_AVAILABLE")
        list(JOIN ARGV "${sep}" line)
        message(NOTICE "${line}")
    endif()
endfunction()
function(set_tests_properties)
endfunction()
function(subdirs)
endfunction()
file(READ "${dir}/CTestTestfile.cmake" text)
string(REGEX REPLACE "\ninclude\\([^\n]*" "" text "${text}")
file(WRITE "${out}" "${text}")
include("${out}")
EOF
}

# run_config <Debug|Release> <name regex or empty> <whole-binary Catch spec>
run_config() {
    cfg=$1 only=$2 spec=$3
    failed=
    echo "== $cfg: safetyhook-ng.tests $spec"
    (cd "$tests" && catch_run "$tests/$cfg/safetyhook-ng.tests" "$spec") ||
        failed="$failed safetyhook-ng.tests"
    cmake -Dconfig="$cfg" -Ddir="$tests" -Dout=/tmp/aggregates.out.cmake -P /tmp/aggregates.cmake \
        2>/tmp/aggregates.txt
    if [ ! -s /tmp/aggregates.txt ]; then
        echo "no aggregate tests listed for $cfg in $tests"
        return 1
    fi
    set -f
    while read -r line; do
        [ -n "$line" ] || continue
        IFS=$sep
        # shellcheck disable=SC2086
        set -- $line
        unset IFS
        name=$1 exe=$2
        shift 2
        [ "$name" != threads.freebsd ] || continue
        if [ -n "$only" ] && ! printf '%s\n' "$name" | grep -qE "$only"; then
            continue
        fi
        echo "== $cfg: $name"
        # Aggregates run Catch binaries, which need the summary; any other test command
        # (noexcept_consumer) keeps exit-status semantics. Stdin is the list being read.
        case ${exe##*/} in
            safetyhook-ng.tests*) runner=catch_run ;;
            *) runner= ;;
        esac
        (cd "$tests" && $runner "$exe" "$@") </dev/null || failed="$failed $name"
    done </tmp/aggregates.txt
    set +f
    if [ -n "$failed" ]; then
        echo "failed in $cfg:$failed"
        return 1
    fi
}

# run_examples <Debug|Release>: every example must exit 0 and end its output with a line "ok".
run_examples() {
    cfg=$1 dir=$PWD/build/freebsd-arm32-clang/examples
    failed=
    cmake -Dconfig="$cfg" -Ddir="$dir" -Dout=/tmp/aggregates.out.cmake -P /tmp/aggregates.cmake \
        2>/tmp/aggregates.txt
    if [ ! -s /tmp/aggregates.txt ]; then
        echo "no examples listed for $cfg in $dir"
        return 1
    fi
    set -f
    while read -r line; do
        [ -n "$line" ] || continue
        IFS=$sep
        # shellcheck disable=SC2086
        set -- $line
        unset IFS
        name=$1 exe=$2
        echo "== $cfg: $name"
        r=0
        out=$(timeout 600 "$exe" </dev/null 2>&1) || r=$?
        if [ "$r" -eq 124 ]; then
            printf '%s\n' "$out"
            echo "$name: timed out after 600 s"
            failed="$failed $name"
        elif [ "$r" -ne 0 ] || [ "$(printf '%s\n' "$out" | tail -n 1)" != ok ]; then
            printf '%s\n' "$out"
            echo "$name: exit status $r, last line is not ok"
            failed="$failed $name"
        fi
    done </tmp/aggregates.txt
    set +f
    if [ -n "$failed" ]; then
        echo "examples failed in $cfg:$failed"
        return 1
    fi
}

armv7() {
    sysctl -n kern.supported_archs | grep -qw armv7
    test -x /libexec/ld-elf32.so.1
    not="~\"$slow\"~\"$malloc\""
    tests=$PWD/build/freebsd-arm32-clang/tests
    sep=$(printf '\037')
    write_aggregates_script
    status=0
    run_config Debug '' "$not" || status=1
    run_config Release 'memory|threads' "\"*memory*\"$not,\"*threads*\"$not,[threads]$not" ||
        status=1
    run_examples Debug || status=1
    run_examples Release || status=1
    return "$status"
}

case ${1-} in
    amd64 | aarch64 | riscv64 | armv7) "$1" ;;
    *)
        echo "usage: $0 <amd64|aarch64|riscv64|armv7>" >&2
        exit 2
        ;;
esac
