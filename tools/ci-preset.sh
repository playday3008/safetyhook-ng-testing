#!/usr/bin/env sh
# Builds and tests one preset in each configuration given, for CI. With a container name, each
# configuration runs through tools/<container>-container.sh; otherwise the preset is configured once
# and built here. With SHNG_TEST_GUEST set to a tools/linux-vm.sh guest, each built configuration's
# tests run in that guest instead, and the guest stays up for the next run; the container must then
# be one that only builds (cross). Every configuration runs even when an earlier one fails.
#
#   tools/ci-preset.sh <preset> <container|''> <config>...
set -u

preset=$1
container=$2
shift 2
tools=$(dirname "$0")
guest=${SHNG_TEST_GUEST-}

status=0
if [ -n "$container" ]; then
    for config in "$@"; do
        if ! "$tools/$container-container.sh" "$preset" "$config"; then
            status=1
        elif [ -n "$guest" ] && ! "$tools/linux-vm.sh" "$guest" "$preset" "$config"; then
            status=1
        fi
    done
    exit "$status"
fi

cmake --preset "$preset" || exit 1
for config in "$@"; do
    if ! cmake --build --preset "$preset-$config"; then
        status=1
    elif [ -n "$guest" ]; then
        "$tools/linux-vm.sh" "$guest" "$preset" "$config" || status=1
    elif ! ctest --preset "$preset-$config"; then
        status=1
    fi
done
exit "$status"
