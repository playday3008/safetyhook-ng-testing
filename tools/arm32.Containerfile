# Native armv7 (armhf) build environment for the linux-arm32-* presets, run under qemu-user by
# tools/arm32-container.sh.
FROM docker.io/library/debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake ninja-build g++ clang clang-tools lld llvm git python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
