# Native riscv64 musl build environment for the linux-rv64-musl-* presets, run under qemu-user
# by tools/rv64-container.sh.
FROM docker.io/library/alpine:3.24
# Alpine's ninja-build package keeps the real ninja off PATH; samurai would stand in for it.
RUN apk add --no-cache bash build-base linux-headers cmake ninja-build clang clang-extra-tools lld llvm git python3 \
    && ln -s /usr/lib/ninja-build/bin/ninja /usr/local/bin/ninja
