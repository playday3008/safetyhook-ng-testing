#!/bin/sh
# Runs a test command and passes only if it exits with status 0 and printed its completion line:
# Catch's closing summary for a safetyhook-ng.tests* binary, a last line "ok" for an example
# (safetyhook-ng.example.*). Any other command keeps its own exit status.
#
#   tools/check-completion.sh <executable> [args...]
#
# An arm64 kernel ends a 32-bit process with exit(0) when it refuses the signal context at
# sigreturn (freebsd32_sigreturn in sys/arm64/arm64/freebsd32_machdep.c returns 0 when
# set_mcontext32 fails, and the signal trampoline goes on to exit(0)), so a zero status alone
# proves nothing there. The freebsd-arm32 presets set this script as CMAKE_CROSSCOMPILING_EMULATOR,
# the one wrapper that Catch's catch_discover_tests applies to its discovered tests as well as
# CMake to add_test; a non-zero status passes through, so SKIP_RETURN_CODE still works.
set -eu

case ${1##*/} in
    safetyhook-ng.tests*) kind=catch ;;
    safetyhook-ng.example.*) kind=example ;;
    *) exec "$@" ;;
esac
if [ "$kind" = catch ]; then
    # catch_discover_tests lists the test cases through the same wrapper and parses the output.
    for arg; do
        case $arg in
            --list-*) exec "$@" ;;
        esac
    done
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/check-completion.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# ctest ends a test that runs past its TIMEOUT with SIGTERM; exiting runs the EXIT trap.
trap 'exit 143' TERM
trap 'exit 130' INT
rc=0
if [ "$kind" = catch ]; then
    # The summary must be this process's own: test cases that run the binary again in a child
    # make the child print one into the same output. Children get only the default reporter, so
    # only this process writes the report file, while the output itself streams as it comes.
    "$@" --reporter console::out="$tmp/report" --reporter console || rc=$?
else
    # The pipeline's status is tee's, so the example's own goes through a file.
    {
        r=0
        "$@" 2>&1 || r=$?
        echo "$r" >"$tmp/status"
    } | tee "$tmp/out"
    rc=$(cat "$tmp/status")
fi
if [ "$rc" -ne 0 ]; then
    exit "$rc"
fi
case $kind in
    catch)
        if ! grep -qsE '^(All tests passed|test cases:)' "$tmp/report"; then
            echo "check-completion: status 0 without Catch's summary; the test binary ended early"
            exit 1
        fi
        ;;
    example)
        if [ "$(tail -n 1 "$tmp/out")" != ok ]; then
            echo "check-completion: exit status 0, but the last line is not ok"
            exit 1
        fi
        ;;
esac
