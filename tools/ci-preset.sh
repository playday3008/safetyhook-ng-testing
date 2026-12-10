#!/usr/bin/env sh
# Builds and tests one preset in each configuration given, for CI. With a container name, each
# configuration runs through tools/<container>-container.sh; otherwise the preset is configured once
# and built here. Every configuration runs even when an earlier one fails.
#
#   tools/ci-preset.sh <preset> <container|''> <config>...
set -u

preset=$1
container=$2
shift 2

status=0
if [ -n "$container" ]; then
    for config in "$@"; do
        "$(dirname "$0")/$container-container.sh" "$preset" "$config" || status=1
    done
    exit "$status"
fi

cmake --preset "$preset" || exit 1
for config in "$@"; do
    if ! cmake --build --preset "$preset-$config" || ! ctest --preset "$preset-$config"; then
        status=1
    fi
done
exit "$status"
