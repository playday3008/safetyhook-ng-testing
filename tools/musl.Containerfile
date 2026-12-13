# Native musl build environment for the linux-x64-musl-* and linux-x86-musl-* presets, run by
# tools/musl-container.sh, and for the linux-arm64-musl-* presets, run by
# tools/arm64-container.sh on an aarch64 host. Podman builds it once per architecture.
FROM docker.io/library/alpine:3.24
# Alpine's ninja-build package keeps the real ninja off PATH; samurai would stand in for it.
RUN apk add --no-cache bash build-base linux-headers cmake ninja-build clang clang-extra-tools lld llvm git python3 \
    && ln -s /usr/lib/ninja-build/bin/ninja /usr/local/bin/ninja
