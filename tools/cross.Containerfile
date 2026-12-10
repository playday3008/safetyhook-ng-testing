# x86_64 build environment for the glibc linux-arm64-*, linux-rv64-* and linux-arm32-* presets,
# run by tools/cross-container.sh. They cross-build with the GCC and LLVM versions CI uses and run
# their tests under qemu-user (cmake/toolchains/linux-cross.cmake).

FROM docker.io/library/ubuntu:26.04
ARG GCC_VERSION=15
ARG LLVM_VERSION=22
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates cmake ninja-build git python3 qemu-user \
        clang-${LLVM_VERSION} clang-tools-${LLVM_VERSION} lld-${LLVM_VERSION} \
        g++-${GCC_VERSION}-aarch64-linux-gnu \
        g++-${GCC_VERSION}-riscv64-linux-gnu \
        g++-${GCC_VERSION}-arm-linux-gnueabihf \
    && for triple in aarch64-linux-gnu riscv64-linux-gnu arm-linux-gnueabihf; do \
        for tool in gcc g++; do \
            update-alternatives --install /usr/bin/$triple-$tool $triple-$tool \
                /usr/bin/$triple-$tool-${GCC_VERSION} 100; \
        done; \
    done \
    && for tool in clang clang++ clang-scan-deps; do \
        update-alternatives --install /usr/bin/$tool $tool /usr/bin/$tool-${LLVM_VERSION} 100; \
    done \
    && rm -rf /var/lib/apt/lists/*
