#!/usr/bin/env bash
# Configures, builds and tests one linux-rv64-* preset in a Podman container.
#
#   tools/rv64-container.sh <preset> [debug|release] [ctest-args...]
#
# The build lands in build/<preset> of this checkout. A linux-rv64-musl-* preset runs in the
# riscv64 Alpine image built from tools/rv64-musl.Containerfile, under qemu-user on an x86 host;
# every other one cross-builds through tools/cross-container.sh.
set -euo pipefail
# shellcheck source=tools/container-run.sh
source "$(dirname "${BASH_SOURCE[0]}")/container-run.sh"

if [[ $# -gt 0 && $1 != linux-rv64-* ]]; then
    echo "$0 runs the linux-rv64-* presets, not $1" >&2
    exit 2
fi
if [[ ${1-} == linux-rv64-musl-* ]]; then
    shng_container_run riscv64 localhost/shng-rv64-musl-build rv64-musl.Containerfile qemu "$@"
else
    exec "$(dirname "${BASH_SOURCE[0]}")/cross-container.sh" "$@"
fi
