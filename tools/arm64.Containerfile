# Native aarch64 build environment for the linux-arm64-* presets, run under qemu-user by
# tools/arm64-container.sh.
FROM registry.fedoraproject.org/fedora:44
RUN dnf -y install cmake ninja-build clang clang-tools-extra lld llvm gcc-c++ libstdc++-devel git python3 && dnf clean all
