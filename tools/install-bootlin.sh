#!/usr/bin/env sh
# Downloads the Bootlin musl toolchain for one architecture, as pinned in tools/bootlin.sha256,
# checks it, and unpacks it to <dest>/<arch>--musl. The linux-rv64-musl-* and linux-arm32-musl-*
# presets cross-build with these (cmake/toolchains/linux-rv64-musl.cmake and
# linux-arm32-musl.cmake).
#
#   tools/install-bootlin.sh <riscv64-lp64d|armv7-eabihf> [dest, default /opt]
#
# Bootlin's stable toolchains carry Linux 5.10 headers, which lack the perf_event_attr fields
# hardware breakpoints use, so the sysroot's kernel headers are replaced with those of the
# distribution's linux-libc-dev cross package for the same architecture. Needs apt.
set -eu

arch=$1
dest=${2:-/opt}
pins="$(dirname "$0")/bootlin.sha256"

case $arch in
    riscv64-lp64d) triple=riscv64-buildroot-linux-musl headers=riscv64 ;;
    armv7-eabihf) triple=arm-buildroot-linux-musleabihf headers=armhf ;;
    *)
        echo "$0: unknown architecture $arch" >&2
        exit 2
        ;;
esac
pin=$(grep "  $arch--musl--" "$pins") || {
    echo "$0: no toolchain for $arch in $pins" >&2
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

rm -rf "${dest:?}/$arch--musl"
mv "$toolchain" "$dest/$arch--musl"
