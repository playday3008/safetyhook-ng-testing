# x86_64 build environment for the glibc linux-arm64-*, linux-rv64-* and linux-arm32-* presets
# and the linux-rv64-musl-* and linux-arm32-musl-* ones, run by tools/cross-container.sh. They
# cross-build with the GCC and LLVM versions CI uses (cmake/toolchains/linux-cross.cmake); the
# tests run in the guests of tools/linux-vm.sh. The linux-rv64-* and musl presets build with
# Bootlin's toolchains, pinned in tools/bootlin.sha256.

FROM docker.io/library/ubuntu:26.04
COPY bootlin.sha256 install-bootlin.sh /usr/local/share/shng/
ARG GCC_VERSION=15
ARG LLVM_VERSION=22
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils cmake ninja-build git python3 \
        clang-${LLVM_VERSION} clang-tools-${LLVM_VERSION} lld-${LLVM_VERSION} \
        g++-${GCC_VERSION}-aarch64-linux-gnu \
        g++-${GCC_VERSION}-arm-linux-gnueabihf \
    && for triple in aarch64-linux-gnu arm-linux-gnueabihf; do \
        for tool in gcc g++; do \
            update-alternatives --install /usr/bin/$triple-$tool $triple-$tool \
                /usr/bin/$triple-$tool-${GCC_VERSION} 100; \
        done; \
    done \
    && for tool in clang clang++ clang-scan-deps; do \
        update-alternatives --install /usr/bin/$tool $tool /usr/bin/$tool-${LLVM_VERSION} 100; \
    done \
    && /usr/local/share/shng/install-bootlin.sh riscv64-lp64d musl \
    && /usr/local/share/shng/install-bootlin.sh riscv64-lp64d glibc \
    && /usr/local/share/shng/install-bootlin.sh armv7-eabihf \
    && rm -rf /var/lib/apt/lists/*
# Buildroot's compiler wrappers find the real compiler next to themselves, so they run from
# their own directory rather than through links.
ENV PATH=/opt/riscv64-lp64d--glibc/bin:/opt/riscv64-lp64d--musl/bin:/opt/armv7-eabihf--musl/bin:$PATH
