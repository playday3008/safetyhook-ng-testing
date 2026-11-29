#!/usr/bin/env bash
# Builds and tests a FreeBSD preset natively in a local qemu VM.
#
#   tools/freebsd-vm.sh <amd64|aarch64> <preset> [debug|release] [ctest-args...]
#   tools/freebsd-vm.sh <amd64|aarch64> --stop
#
# The release image, the disk overlay, the ssh key and the cloud-init seed live under
# ${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd/, never in the repository. A running VM
# and a provisioned overlay are reused. The exit code is ctest's, or that of the step that
# failed before it.
set -euo pipefail

readonly release=15.1-RELEASE
readonly guest_user=shng

usage() {
    echo "usage: $0 <amd64|aarch64> <preset> [debug|release] [ctest-args...]" >&2
    echo "       $0 <amd64|aarch64> --stop" >&2
    exit 2
}

log() {
    echo "freebsd-vm: $*" >&2
}

die() {
    log "$*"
    exit 1
}

[[ $# -ge 2 ]] || usage
arch=$1
shift

case $arch in
    amd64)
        image_arch=amd64
        port=2222
        boot_timeout=600
        qemu=(qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4G)
        ;;
    aarch64)
        image_arch=arm64-aarch64
        port=2223
        # TCG is several times slower, and the first boot installs packages.
        boot_timeout=3600
        qemu=(qemu-system-aarch64 -M virt -cpu max -smp 4 -m 4G
            -bios /usr/share/edk2/aarch64/QEMU_EFI.fd)
        ;;
    *)
        usage
        ;;
esac

cache=${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd
state=$cache/$arch
image_name=FreeBSD-$release-$image_arch-BASIC-CLOUDINIT-ufs.qcow2
image=$cache/$image_name
base_url=https://download.freebsd.org/releases/VM-IMAGES/$release/$arch/Latest
key=$state/id_ed25519
overlay=$state/disk.qcow2
seed=$state/seed.iso
pidfile=$state/qemu.pid
# Written by the last provisioning command, so its presence means every earlier one ran.
readonly provisioned_marker=/var/db/shng-provisioned

ssh_opts=(-i "$key" -p "$port"
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes -o AddKeysToAgent=no)

guest() {
    # The command is built on this side, quoted for the guest shell.
    # shellcheck disable=SC2029
    ssh "${ssh_opts[@]}" "$guest_user@127.0.0.1" "$@"
}

vm_pid() {
    local pid
    [[ -f $pidfile ]] || return 1
    pid=$(<"$pidfile")
    [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null || return 1
    # A stale pidfile may name an unrelated process that reused the pid.
    grep -qa "$overlay" "/proc/$pid/cmdline" 2>/dev/null || return 1
    echo "$pid"
}

stop_vm() {
    local pid i
    if ! pid=$(vm_pid); then
        log "no VM running for $arch"
        rm -f "$pidfile"
        return 0
    fi
    log "shutting down the $arch VM"
    guest sudo shutdown -p now >/dev/null 2>&1 || true
    for ((i = 0; i < 120; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        log "the guest did not power off, killing qemu"
        kill "$pid"
    fi
    rm -f "$pidfile"
}

fetch_image() {
    # Each arch's Latest/ directory publishes its own checksum list.
    local xz=$cache/$image_name.xz sums=$cache/CHECKSUM.SHA256.$arch want got
    [[ -f $image ]] && return 0
    mkdir -p "$cache"
    if [[ ! -f $xz ]]; then
        log "downloading $image_name.xz"
        curl -fL --retry 3 -o "$xz.part" "$base_url/$image_name.xz"
        mv "$xz.part" "$xz"
    fi
    if [[ ! -f $sums ]]; then
        curl -fL --retry 3 -o "$sums.part" "$base_url/CHECKSUM.SHA256"
        mv "$sums.part" "$sums"
    fi
    # Lines read "SHA256 (<file>) = <hash>".
    want=$(awk -v f="($image_name.xz)" '$1 == "SHA256" && $2 == f { print $4 }' "$sums")
    [[ -n $want ]] || die "$image_name.xz is not listed in $sums"
    got=$(sha256sum "$xz" | awk '{ print $1 }')
    if [[ $got != "$want" ]]; then
        rm -f "$xz"
        die "checksum mismatch for $image_name.xz (removed, rerun to download again)"
    fi
    log "unpacking $image_name.xz"
    xz -dc "$xz" >"$image.part"
    mv "$image.part" "$image"
}

make_seed() {
    local dir
    dir=$(mktemp -d)
    # Quoted delimiters: nothing below is expanded except the key, which is substituted after.
    cat >"$dir/meta-data" <<'EOF'
instance-id: safetyhook-ng
local-hostname: safetyhook-ng
EOF
    cat >"$dir/user-data" <<'EOF'
#cloud-config
users:
  - name: shng
    groups: wheel
    shell: /bin/sh
    sudo: "ALL=(ALL) NOPASSWD: ALL"
    ssh_authorized_keys:
      - @PUBKEY@
packages:
  - cmake
  - ninja
  - git
  - python3
  - rsync
  - sudo
runcmd:
  - grep -q '^proc[[:space:]]' /etc/fstab || echo 'proc /proc procfs rw 0 0' >> /etc/fstab
  - mount | grep -q ' on /proc ' || mount -t procfs proc /proc
  - touch /var/db/shng-provisioned
EOF
    sed -i "s|@PUBKEY@|$(<"$key.pub")|" "$dir/user-data"
    if command -v xorriso >/dev/null; then
        xorriso -as mkisofs -quiet -o "$seed" -V cidata -J -r "$dir"
    elif command -v genisoimage >/dev/null; then
        genisoimage -quiet -o "$seed" -V cidata -J -r "$dir"
    else
        rm -rf "$dir"
        die "neither xorriso nor genisoimage is installed"
    fi
    rm -rf "$dir"
}

prepare_disk() {
    mkdir -p "$state"
    if [[ ! -f $key ]]; then
        # The overlay was provisioned with the old key, so it goes too.
        rm -f "$overlay" "$seed"
        ssh-keygen -q -t ed25519 -N '' -C "safetyhook-ng-freebsd-vm" -f "$key"
    fi
    [[ -f $seed ]] || make_seed
    if [[ ! -f $overlay ]]; then
        qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$overlay" 20G
    fi
}

boot_vm() {
    local seed_drive
    if [[ $arch == amd64 ]]; then
        [[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not accessible"
        seed_drive=file=$seed,format=raw,media=cdrom
    else
        seed_drive=file=$seed,format=raw,if=virtio,readonly=on
    fi
    log "booting the $arch VM (ssh on 127.0.0.1:$port)"
    "${qemu[@]}" \
        -drive "file=$overlay,format=qcow2,if=virtio" \
        -drive "$seed_drive" \
        -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" \
        -display none \
        -serial "file:$state/serial.log" \
        -daemonize -pidfile "$pidfile"
}

wait_ready() {
    local deadline=$((SECONDS + boot_timeout))
    # which, not command -v: the guest's sh takes one name per command -v.
    until guest "test -f $provisioned_marker && which cmake ninja git python3 rsync" \
        >/dev/null 2>&1; do
        if ! vm_pid >/dev/null; then
            die "qemu exited; see $state/serial.log"
        fi
        if ((SECONDS >= deadline)); then
            die "the VM was not ready after ${boot_timeout}s; see $state/serial.log"
        fi
        sleep 5
    done
}

if [[ $1 == --stop ]]; then
    [[ $# -eq 1 ]] || usage
    stop_vm
    exit 0
fi

preset=$1
shift
config=debug
if [[ $# -gt 0 && ($1 == debug || $1 == release) ]]; then
    config=$1
    shift
fi

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if ! vm_pid >/dev/null; then
    fetch_image
    prepare_disk
    boot_vm
fi
wait_ready

log "syncing $repo to ~/src"
rsync -a --delete --exclude /build/ --exclude /.git/ -e "ssh ${ssh_opts[*]}" \
    "$repo/" "$guest_user@127.0.0.1:src/"

build_cmd=$(printf 'cd src && cmake --preset %q && cmake --build --preset %q' \
    "$preset" "$preset-$config")
guest "$build_cmd"

ctest_cmd=$(printf 'cd src && ctest --preset %q' "$preset-$config")
if [[ $# -gt 0 ]]; then
    ctest_cmd+=$(printf ' %q' "$@")
fi
rc=0
guest "$ctest_cmd" || rc=$?
exit "$rc"
