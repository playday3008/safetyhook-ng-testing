#!/usr/bin/env sh
# Downloads the Bootlin toolchain for one architecture and libc, as pinned in
# tools/bootlin.sha256, checks it, and unpacks it to <dest>/<arch>--<libc>. The linux-rv64-*,
# linux-rv64-musl-* and linux-arm32-musl-* presets cross-build with these
# (cmake/toolchains/linux-rv64.cmake, linux-rv64-musl.cmake and linux-arm32-musl.cmake).
#
#   tools/install-bootlin.sh <riscv64-lp64d|armv7-eabihf> [musl|glibc, default musl] \
#       [dest, default /opt]
#
# Bootlin's stable toolchains carry Linux 5.10 headers, which lack the perf_event_attr fields
# hardware breakpoints use, so the sysroot's kernel headers are replaced with those of the
# distribution's linux-libc-dev cross package for the same architecture. Needs apt.
set -eu

arch=$1
libc=${2:-musl}
dest=${3:-/opt}
pins="$(dirname "$0")/bootlin.sha256"

case $libc in
    musl | glibc) ;;
    *)
        echo "$0: unknown libc $libc" >&2
        exit 2
        ;;
esac
case $arch-$libc in
    riscv64-lp64d-musl) triple=riscv64-buildroot-linux-musl headers=riscv64 ;;
    riscv64-lp64d-glibc) triple=riscv64-buildroot-linux-gnu headers=riscv64 ;;
    armv7-eabihf-musl) triple=arm-buildroot-linux-musleabihf headers=armhf ;;
    *)
        echo "$0: no $libc toolchain for $arch" >&2
        exit 2
        ;;
esac
pin=$(grep "  $arch--$libc--" "$pins") || {
    echo "$0: no toolchain for $arch--$libc in $pins" >&2
    exit 2
}
name=${pin##* }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSLo "$work/$name" \
    "https://toolchains.bootlin.com/downloads/releases/toolchains/$arch/tarballs/$name"
(cd "$work" && printf '%s\n' "$pin" | sha256sum -c -)
tar -xJf "$work/$name" -C "$work"
toolchain="$work/${name%.tar.xz}"

(cd "$work" && apt-get download -o APT::Sandbox::User=root "linux-libc-dev-$headers-cross")
dpkg-deb -x "$work"/linux-libc-dev-"$headers"-cross_*.deb "$work/headers"
cp -a "$work"/headers/usr/*/include/. "$toolchain/$triple/sysroot/usr/include/"

rm -rf "${dest:?}/$arch--$libc"
mv "$toolchain" "$dest/$arch--$libc"
