#!/usr/bin/env bash
# Builds and tests a FreeBSD preset in a local qemu VM.
#
#   tools/freebsd-vm.sh <amd64|aarch64> <preset> [debug|release] [ctest-args...]
#   tools/freebsd-vm.sh <riscv64|armv7> <preset> [debug|release] [catch-args...]
#   tools/freebsd-vm.sh <amd64|aarch64|riscv64|armv7> --stop
#   tools/freebsd-vm.sh <riscv64|armv7> --sysroot
#
# amd64 and aarch64 build natively in the guest and run ctest there. They boot the cloud-init
# image, which provisions itself on first boot.
#
# riscv64 has no cloud-init image, and building in a TCG guest would take hours. The script
# provisions the guest once over its serial console, cross-builds on the host with the
# freebsd-rv64 toolchain file against a sysroot taken from the release's base.txz, then copies
# the test executables into the guest and runs them without cmake: with catch-args, the test
# binary with those arguments only; without, the whole test binary, then each add_test
# aggregate's command line. With --sysroot, it only fetches the sysroot the freebsd-rv64 toolchain
# file expects, and boots nothing. The EDK2 RISC-V firmware is taken from SHNG_EDK2_RISCV_CODE and
# SHNG_EDK2_RISCV_VARS when both are set, else from the first known location that has it.
#
# armv7 has no VM of its own: FreeBSD publishes armv7 only as a board image. It boots the aarch64
# VM (--stop stops that VM too), cross-builds with the freebsd-arm32 toolchain file and runs the
# tests as a 32-bit process under the arm64 kernel's freebsd32 layer, the way riscv64 runs them.
# Its sysroot holds the headers of the arm64 release's base.txz and the armv7 libraries of its
# lib32.txz. The arm machine headers that base.txz ships for the lib32 build lack some that the
# rest include, endian.h among them, so <machine/...> comes from the armv7 GENERICSD image, which
# the guest attaches and mounts read-only; assembling the sysroot therefore boots the VM.
#
# The release images, the sysroot, the disk overlay, the firmware copies, the ssh key and the
# cloud-init seed live under ${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd/, never in
# the repository. A running VM and a provisioned overlay are reused. The exit code is ctest's
# (riscv64: 1 if any test command failed), or that of the step that failed before it.
set -euo pipefail

readonly release=15.1-RELEASE
readonly guest_user=shng

usage() {
    echo "usage: $0 <amd64|aarch64> <preset> [debug|release] [ctest-args...]" >&2
    echo "       $0 <riscv64|armv7> <preset> [debug|release] [catch-args...]" >&2
    echo "       $0 <amd64|aarch64|riscv64|armv7> --stop" >&2
    echo "       $0 <riscv64|armv7> --sysroot" >&2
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
# The VM whose image, state and port the mode uses.
vm_arch=$arch

case $arch in
    amd64)
        image_name=FreeBSD-$release-amd64-BASIC-CLOUDINIT-ufs.qcow2
        port=2222
        boot_timeout=600
        qemu=(qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4G)
        ;;
    aarch64 | armv7)
        vm_arch=aarch64
        image_name=FreeBSD-$release-arm64-aarch64-BASIC-CLOUDINIT-ufs.qcow2
        port=2223
        # TCG is several times slower, and the first boot installs packages.
        boot_timeout=3600
        # cortex-a72 lacks FEAT_LPA2, which hangs edk2 2025.11, and keeps AArch32 at EL0 for freebsd32.
        qemu=(qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 4 -m 4G
            -bios /usr/share/edk2/aarch64/QEMU_EFI.fd)
        ;;
    riscv64)
        image_name=FreeBSD-$release-riscv-riscv64-ufs.qcow2
        port=2224
        # Covers the first boot, which grows the file system, and sshd generating its host keys.
        boot_timeout=3600
        # With ACPI on, EDK2 hands the loader no device tree, which the FreeBSD riscv kernel needs.
        qemu=(qemu-system-riscv64 -M "virt,acpi=off" -cpu rv64 -smp 4 -m 4G)
        ;;
    *)
        usage
        ;;
esac

cache=${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/freebsd
state=$cache/$vm_arch
image=$cache/$image_name
base_url=https://download.freebsd.org/releases/VM-IMAGES/$release/$vm_arch/Latest
key=$state/id_ed25519
overlay=$state/disk.qcow2
seed=$state/seed.iso
pidfile=$state/qemu.pid
console=$state/serial.sock
# riscv64: written once provision_serial has provisioned the current overlay.
host_marker=$state/provisioned
# Must match the default in cmake/toolchains/freebsd-rv64.cmake and freebsd-arm32.cmake.
sysroot=$cache/sysroot-$arch-$release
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

# riscv64 only: root over ssh, for the steps the guest user may not take.
guest_root() {
    # shellcheck disable=SC2029
    ssh "${ssh_opts[@]}" root@127.0.0.1 "$@"
}

# Runs one shell command line as root in the guest: over ssh as root in the riscv64 guest, which
# has no sudo, else with sudo, which cloud-init set up for the guest user.
guest_admin() {
    if [[ $arch == riscv64 ]]; then
        guest_root "$1"
    else
        guest "$(printf 'sudo sh -c %q' "$1")"
    fi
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
        log "no VM running for $vm_arch"
        rm -f "$pidfile"
        return 0
    fi
    log "shutting down the $vm_arch VM"
    if [[ $arch == riscv64 ]]; then
        # There is no sudo in that guest.
        guest_root shutdown -p now >/dev/null 2>&1 || true
    else
        guest sudo shutdown -p now >/dev/null 2>&1 || true
    fi
    for ((i = 0; i < 300; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        log "the guest did not power off, killing qemu"
        kill "$pid"
    fi
    rm -f "$pidfile"
}

# Downloads <url> to <file> unless it is there already.
download() {
    local url=$1 file=$2
    [[ -f $file ]] && return 0
    log "downloading $url"
    curl -fL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
}

# Removes <file> and fails unless its SHA-256 is <want>.
verify() {
    local file=$1 want=$2 got
    got=$(sha256sum "$file" | awk '{ print $1 }')
    if [[ $got != "$want" ]]; then
        rm -f "$file"
        die "checksum mismatch for $file (removed, rerun to download again)"
    fi
}

fetch_image() {
    # Each arch's Latest/ directory publishes its own checksum list.
    local xz=$cache/$image_name.xz sums=$cache/CHECKSUM.SHA256.$vm_arch want
    [[ -f $image ]] && return 0
    mkdir -p "$cache"
    download "$base_url/$image_name.xz" "$xz"
    download "$base_url/CHECKSUM.SHA256" "$sums"
    # Lines read "SHA256 (<file>) = <hash>".
    want=$(awk -v f="($image_name.xz)" '$1 == "SHA256" && $2 == f { print $4 }' "$sums")
    [[ -n $want ]] || die "$image_name.xz is not listed in $sums"
    verify "$xz" "$want"
    log "unpacking $image_name.xz"
    xz -dc "$xz" >"$image.part"
    mv "$image.part" "$image"
}

# Extracts the named members of <archive> into <dir>. GNU tar warns about each file flag record
# bsdtar wrote.
untar() {
    local archive=$1 dir=$2 quiet=()
    shift 2
    if tar --version 2>/dev/null | grep -q 'GNU tar'; then
        quiet=(--warning=no-unknown-keyword)
    fi
    tar "${quiet[@]}" -xf "$archive" -C "$dir" "$@"
}

# Downloads the <set>.txz distribution set from releases/<dist>/$release to <file>, unless it is
# there already, and verifies it against that release's MANIFEST, kept as <manifest>.
fetch_dist() {
    local dist=$1 set=$2 file=$3 manifest=$4 want
    local dist_url=https://download.freebsd.org/releases/$dist/$release
    mkdir -p "$cache"
    download "$dist_url/$set.txz" "$file"
    download "$dist_url/MANIFEST" "$manifest"
    # Lines read "<file>\t<sha256>\t<count>\t<name>\t<description>\t<default>".
    want=$(awk -v f="$set.txz" '$1 == f { print $2 }' "$manifest")
    [[ -n $want ]] || die "$set.txz is not listed in $manifest"
    verify "$file" "$want"
}

fetch_sysroot() {
    [[ -f $sysroot/.complete ]] && return 0
    if [[ $arch == armv7 ]]; then
        fetch_arm32_sysroot
        return
    fi
    local txz=$cache/base-$arch-$release.txz
    fetch_dist riscv/riscv64 base "$txz" "$cache/MANIFEST.$arch-$release"
    log "extracting the sysroot to $sysroot"
    rm -rf "$sysroot"
    mkdir -p "$sysroot"
    # Headers, crt objects and libraries are all a cross link needs.
    untar "$txz" "$sysroot" ./lib ./usr/include ./usr/lib
    touch "$sysroot/.complete"
}

# armv7: copies /usr/include/machine out of the armv7 GENERICSD image to <file> as a tar archive.
# The guest attaches the image read-only, mounts its UFS partition read-only and archives the
# headers; nothing is written to the image.
fetch_arm32_machine_headers() {
    local file=$1 name=FreeBSD-$release-arm-armv7-GENERICSD.img
    local url=https://download.freebsd.org/releases/arm/armv7/ISO-IMAGES/${release%-RELEASE}
    local xz=$cache/$name.xz sums=$cache/CHECKSUM.SHA256.armv7-GENERICSD want script
    [[ -f $file ]] && return 0
    download "$url/$name.xz" "$xz"
    download "$url/CHECKSUM.SHA256-FreeBSD-$release-arm-armv7-GENERICSD" "$sums"
    want=$(awk -v f="($name.xz)" '$1 == "SHA256" && $2 == f { print $4 }' "$sums")
    [[ -n $want ]] || die "$name.xz is not listed in $sums"
    verify "$xz" "$want"
    start_vm
    log "reading /usr/include/machine from $name in the guest"
    guest 'cat > /tmp/shng-armv7.img.xz' <"$xz"
    # The image holds an MBR with the FAT boot partition in s1 and the UFS root in s2a.
    script=$(
        cat <<'EOF'
set -e
md=
cleanup() {
    umount /mnt/shng-armv7 2>/dev/null || true
    [ -z "$md" ] || mdconfig -d -u "$md"
    rm -f /tmp/shng-armv7.img /tmp/shng-armv7.img.xz
}
trap cleanup EXIT
xz -dc /tmp/shng-armv7.img.xz > /tmp/shng-armv7.img
md=$(mdconfig -a -t vnode -o readonly -f /tmp/shng-armv7.img)
mkdir -p /mnt/shng-armv7
mount -t ufs -o ro "/dev/${md}s2a" /mnt/shng-armv7
tar -cf /tmp/shng-armv7-machine.tar -C /mnt/shng-armv7/usr/include machine
EOF
    )
    guest_admin "$script"
    guest_admin 'cat /tmp/shng-armv7-machine.tar && rm /tmp/shng-armv7-machine.tar' >"$file.part"
    mv "$file.part" "$file"
}

fetch_arm32_sysroot() {
    local base=$cache/base-aarch64-$release.txz lib32=$cache/lib32-aarch64-$release.txz
    local manifest=$cache/MANIFEST.aarch64-$release machine=$cache/machine-armv7-$release.tar
    fetch_dist arm64/aarch64 base "$base" "$manifest"
    fetch_dist arm64/aarch64 lib32 "$lib32" "$manifest"
    fetch_arm32_machine_headers "$machine"
    log "assembling the sysroot in $sysroot"
    rm -rf "$sysroot"
    mkdir -p "$sysroot"
    untar "$base" "$sysroot" ./usr/include
    untar "$lib32" "$sysroot" ./usr/lib32
    rm -rf "$sysroot/usr/include/machine"
    tar -xf "$machine" -C "$sysroot/usr/include"
    [[ -f $sysroot/usr/include/machine/endian.h && -f $sysroot/usr/include/machine/sysarch.h ]] ||
        die "$machine holds no arm machine headers"
    # clang's FreeBSD driver links an arm target against /usr/lib, and the linker scripts in
    # lib32 name /usr/lib32, which the link looks up inside the sysroot.
    ln -s lib32 "$sysroot/usr/lib"
    touch "$sysroot/.complete"
}

# Prints the EDK2 RISC-V code and variable store images, one per line.
find_riscv_firmware() {
    local dir
    if [[ -n ${SHNG_EDK2_RISCV_CODE:-} || -n ${SHNG_EDK2_RISCV_VARS:-} ]]; then
        [[ -f ${SHNG_EDK2_RISCV_CODE:-} && -f ${SHNG_EDK2_RISCV_VARS:-} ]] ||
            die "SHNG_EDK2_RISCV_CODE and SHNG_EDK2_RISCV_VARS must both name existing files"
        printf '%s\n' "$SHNG_EDK2_RISCV_CODE" "$SHNG_EDK2_RISCV_VARS"
        return 0
    fi
    # Fedora (edk2-riscv64), Arch (edk2-riscv), Debian and Ubuntu (qemu-efi-riscv64).
    for dir in /usr/share/edk2/riscv /usr/share/edk2/riscv64 /usr/share/qemu-efi-riscv64; do
        if [[ -f $dir/RISCV_VIRT_CODE.fd && -f $dir/RISCV_VIRT_VARS.fd ]]; then
            printf '%s\n' "$dir/RISCV_VIRT_CODE.fd" "$dir/RISCV_VIRT_VARS.fd"
            return 0
        fi
    done
    # The build QEMU itself ships, installed under its data directory.
    for dir in /usr/share/qemu /usr/local/share/qemu; do
        if [[ -f $dir/edk2-riscv-code.fd && -f $dir/edk2-riscv-vars.fd ]]; then
            printf '%s\n' "$dir/edk2-riscv-code.fd" "$dir/edk2-riscv-vars.fd"
            return 0
        fi
    done
    die "no EDK2 RISC-V firmware found in /usr/share/edk2/riscv, /usr/share/edk2/riscv64," \
        "/usr/share/qemu-efi-riscv64, /usr/share/qemu or /usr/local/share/qemu; install it" \
        "(edk2-riscv64 on Fedora, qemu-efi-riscv64 on Debian) or set SHNG_EDK2_RISCV_CODE" \
        "and SHNG_EDK2_RISCV_VARS"
}

# Copies the firmware into the VM's state, padded to the 32 MiB the virt machine's flash banks
# require. boot_vm starts each boot from a fresh copy of the variable store template.
prepare_firmware() {
    local fw
    [[ -f $state/edk2-code.fd && -f $state/edk2-vars-template.fd ]] && return 0
    mapfile -t fw < <(find_riscv_firmware)
    log "using EDK2 firmware ${fw[0]}"
    cp "${fw[0]}" "$state/edk2-code.fd.part"
    cp "${fw[1]}" "$state/edk2-vars-template.fd.part"
    truncate -s 32M "$state/edk2-code.fd.part" "$state/edk2-vars-template.fd.part"
    mv "$state/edk2-code.fd.part" "$state/edk2-code.fd"
    mv "$state/edk2-vars-template.fd.part" "$state/edk2-vars-template.fd"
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
    if [[ $arch == riscv64 ]]; then
        prepare_firmware
    else
        [[ -f $seed ]] || make_seed
    fi
    if [[ ! -f $overlay ]]; then
        rm -f "$host_marker"
        qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$overlay" 20G
    fi
}

boot_vm() {
    local extra=()
    case $arch in
        amd64)
            [[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not accessible"
            extra=(-drive "file=$overlay,format=qcow2,if=virtio"
                -drive "file=$seed,format=raw,media=cdrom" -serial "file:$state/serial.log"
                -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22")
            ;;
        aarch64 | armv7)
            extra=(-drive "file=$overlay,format=qcow2,if=virtio"
                -drive "file=$seed,format=raw,if=virtio,readonly=on"
                -serial "file:$state/serial.log"
                -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22")
            ;;
        riscv64)
            # A variable store kept across boots puts the EFI shell ahead of the disk; with a
            # fresh one, the firmware follows QEMU's boot order, where bootindex puts the disk
            # first. The console is a socket for provisioning, logged to serial.log as well.
            cp "$state/edk2-vars-template.fd" "$state/edk2-vars.fd"
            rm -f "$console"
            extra=(-drive "if=pflash,unit=0,format=raw,readonly=on,file=$state/edk2-code.fd"
                -drive "if=pflash,unit=1,format=raw,file=$state/edk2-vars.fd"
                -drive "file=$overlay,format=qcow2,if=none,id=disk0"
                -device "virtio-blk-pci,drive=disk0,bootindex=0"
                -chardev "socket,id=con0,path=$console,server=on,wait=off,logfile=$state/serial.log"
                -serial chardev:con0
                # An explicit device: the riscv virt machine does not create -nic devices.
                -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22"
                -device "virtio-net-pci,netdev=net0")
            ;;
    esac
    log "booting the $vm_arch VM (ssh on 127.0.0.1:$port)"
    "${qemu[@]}" \
        "${extra[@]}" \
        -display none \
        -daemonize -pidfile "$pidfile"
}

# Logs in as root on the serial console (the release image's root has no password), adds the
# guest user with the ssh key, lets the key log in as root too (key only), enables sshd and
# mounts procfs. Each step is safe to repeat, so a provisioning cut short is simply run again.
provision_serial() {
    local cmds
    cmds=$(
        cat <<EOF
pw usershow $guest_user >/dev/null 2>&1 || pw useradd -n $guest_user -m -d /home/$guest_user -G wheel -s /bin/sh
install -d -o $guest_user -g $guest_user -m 700 /home/$guest_user/.ssh
echo '$(<"$key.pub")' > /home/$guest_user/.ssh/authorized_keys
chown $guest_user:$guest_user /home/$guest_user/.ssh/authorized_keys && chmod 600 /home/$guest_user/.ssh/authorized_keys
install -d -m 700 /root/.ssh && cp /home/$guest_user/.ssh/authorized_keys /root/.ssh/authorized_keys
sysrc sshd_enable=YES sshd_flags='-o PermitRootLogin=prohibit-password' >/dev/null
service sshd status >/dev/null 2>&1 && service sshd restart || service sshd start
grep -q '^proc[[:space:]]' /etc/fstab || echo 'proc /proc procfs rw 0 0' >> /etc/fstab
mount | grep -q ' on /proc ' || mount -t procfs proc /proc
touch $provisioned_marker
EOF
    )
    log "provisioning the $arch VM over its serial console"
    # The script is this file's own text, not downloaded data.
    python3 -I - "$console" "$boot_timeout" "$state/serial.log" "$cmds" <<'EOF'
import re, socket, sys, time

path, timeout, logname, cmds = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
deadline = time.monotonic() + timeout

def fail(msg):
    sys.exit(f"freebsd-vm: {msg}; see {logname}")

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
while True:
    try:
        sock.connect(path)
        break
    except OSError:
        if time.monotonic() >= deadline:
            fail("the serial console socket did not appear")
        time.sleep(1)
sock.settimeout(1)

buf = ""

def expect(pattern, limit, nudge=None):
    """Reads until `pattern` matches the output since the last match, sending `nudge`
    every 60 s of silence. Returns the match."""
    global buf
    end = min(deadline, time.monotonic() + limit)
    quiet = time.monotonic()
    while True:
        m = re.search(pattern, buf)
        if m:
            buf = buf[m.end():]
            return m
        if time.monotonic() >= end:
            fail(f"timed out waiting for {pattern!r} on the serial console")
        try:
            data = sock.recv(4096)
        except socket.timeout:
            data = None
        if data == b"":
            fail("the serial console closed")
        if data:
            buf = (buf + data.decode("utf-8", "replace"))[-8192:]
            quiet = time.monotonic()
        elif nudge and time.monotonic() - quiet >= 60:
            # The login prompt may have gone by before this connected.
            sock.sendall(nudge)
            quiet = time.monotonic()

def send(line):
    sock.sendall(line.encode() + b"\r")

expect(r"login: $", timeout, nudge=b"\r")
send("root")
m = expect(r"(# $|Password:)", 300)
if m.group(1) == "Password:":
    fail("root asks for a password")
for cmd in cmds.splitlines():
    # The echoed command shows "$?", not digits, so only the output matches.
    send(f"{cmd}; echo shng-rc=$?")
    rc = int(expect(r"shng-rc=(\d+)", 1800).group(1))
    if rc != 0:
        fail(f"provisioning command failed with {rc}: {cmd}")
send("exit")
EOF
}

# Boots the VM unless it runs already, provisions it if needed and waits until it is ready.
start_vm() {
    if ! vm_pid >/dev/null; then
        fetch_image
        prepare_disk
        boot_vm
    fi
    if [[ $arch == riscv64 && ! -f $host_marker ]]; then
        provision_serial
        touch "$host_marker"
    fi
    wait_ready
}

wait_ready() {
    local deadline=$((SECONDS + boot_timeout)) check
    if [[ $arch == riscv64 ]]; then
        check="test -f $provisioned_marker"
    else
        # which, not command -v: the guest's sh takes one name per command -v.
        check="test -f $provisioned_marker && which cmake ninja git python3 rsync"
    fi
    # rc removes the /firstboot sentinel at the end of the first boot and then reboots if a
    # first-boot script asked for it (the images' first boot installs base updates and does).
    # Ready means the boot is past that point and still the same boot a while later.
    check="$check && test ! -e /firstboot && sysctl -n kern.boottime"
    local boot again
    while true; do
        if boot=$(guest "$check" 2>/dev/null); then
            sleep 20
            if again=$(guest "$check" 2>/dev/null) && [[ $again == "$boot" ]]; then
                return
            fi
        fi
        if ! vm_pid >/dev/null; then
            die "qemu exited; see $state/serial.log"
        fi
        if ((SECONDS >= deadline)); then
            die "the VM was not ready after ${boot_timeout}s; see $state/serial.log"
        fi
        sleep 5
    done
}

# Prints each add_test of the build tree's tests/ directory for <config> whose command is not
# NOT_AVAILABLE, one per line: the name, the executable and each argument, separated by 0x1f.
# CMake reads the generated file itself, so the arguments come out unquoted exactly as ctest
# would pass them. Catch's discovered tests come from an include() and are left out.
list_aggregates() {
    local tests_dir=$1 config=$2 script rc
    script=$(mktemp "$state/aggregates.XXXXXX")
    cat >"$script" <<'EOF'
set(CTEST_CONFIGURATION_TYPE "${config}")
string(ASCII 31 sep)
function(add_test name)
    if(NOT "${ARGV1}" STREQUAL "NOT_AVAILABLE")
        list(JOIN ARGV "${sep}" line)
        message(NOTICE "${line}")
    endif()
endfunction()
function(set_tests_properties)
endfunction()
function(subdirs)
endfunction()
file(READ "${dir}/CTestTestfile.cmake" text)
string(REGEX REPLACE "\ninclude\\([^\n]*" "" text "${text}")
file(WRITE "${out}" "${text}")
include("${out}")
EOF
    rc=0
    cmake -Dconfig="$config" -Ddir="$tests_dir" -Dout="$script.cmake" -P "$script" 2>&1 || rc=$?
    rm -f "$script" "$script.cmake"
    return "$rc"
}

# Runs one guest command line, a Catch test binary when <catch> is 1, with its output shown as it
# comes. Fails if the command fails or, for a test binary, if the output lacks Catch's closing
# summary: a process that ends early with status 0 has not passed. On an arm64 kernel, a 32-bit
# process that takes a signal in Thumb state does exactly that (freebsd32_sigreturn in
# sys/arm64/arm64/freebsd32_machdep.c returns 0 when set_mcontext32 refuses the context, and the
# signal trampoline goes on to exit(0)).
run_test() {
    local cmd=$1 catch=$2 out rc=0
    out=$(mktemp "$state/test-output.XXXXXX")
    # ssh would otherwise read the caller's stdin, such as the rest of the aggregate list.
    guest "$cmd" </dev/null | tee "$out" || rc=$?
    if [[ $rc -eq 0 && $catch -eq 1 ]] &&
        ! grep -qE '^(All tests passed|test cases:)' "$out"; then
        log "no Catch summary in the output; the test binary ended early"
        rc=1
    fi
    rm -f "$out"
    return "$rc"
}

# Cross-builds <preset> on the host, copies its test executables and shared libraries into the
# guest and runs them there. The tests name their own modules by build-tree path and the build
# tree's runpath finds the rest, so the outputs go to the same absolute path in the guest.
run_cross() {
    local config_name build_dir tests_dir bin_dir dirs=() aggregates name cmd failed=() fields catch
    config_name=${config^}
    fetch_sysroot
    cmake --preset "$preset"
    cmake --build --preset "$preset-$config"

    build_dir=$repo/build/$preset
    tests_dir=$build_dir/tests
    bin_dir=$tests_dir/$config_name
    [[ -d $bin_dir ]] || die "$bin_dir does not exist"
    dirs=("tests/$config_name")
    if [[ -d $build_dir/lib/$config_name ]]; then
        dirs+=("lib/$config_name")
    fi
    if [[ $arch == armv7 ]]; then
        # An arm64 kernel takes 32-bit binaries only on a CPU that runs AArch32 at EL0
        # (register_elf32_brand in sys/arm64/arm64/elf32_machdep.c), and lists armv7 in
        # kern.supported_archs only then (kern_mib.c).
        guest 'sysctl -n kern.supported_archs' | grep -qw armv7 ||
            die "the aarch64 VM's CPU (${qemu[*]}) does not run AArch32 at EL0"
        guest 'test -x /libexec/ld-elf32.so.1' ||
            die "the aarch64 VM has no 32-bit libraries (lib32)"
    fi
    log "copying ${dirs[*]} to $build_dir in the guest"
    guest_admin "$(printf 'rm -rf %q && mkdir -p %q && chown %q %q' \
        "$build_dir" "$build_dir" "$guest_user" "$build_dir")"
    tar -C "$build_dir" --exclude='*.a' -cf - "${dirs[@]}" |
        guest "$(printf 'tar -xf - -C %q' "$build_dir")"

    if [[ $# -gt 0 ]]; then
        local rc=0
        run_test "$(printf 'cd %q && %q' "$tests_dir" "$bin_dir/safetyhook-ng.tests")$(printf ' %q' "$@")" 1 ||
            rc=$?
        exit "$rc"
    fi

    aggregates=$(list_aggregates "$tests_dir" "$config_name")
    log "running safetyhook-ng.tests"
    run_test "$(printf 'cd %q && %q' "$tests_dir" "$bin_dir/safetyhook-ng.tests")" 1 ||
        failed+=("safetyhook-ng.tests")
    while IFS=$'\x1f' read -r -a fields; do
        [[ ${#fields[@]} -ge 2 ]] || continue
        name=${fields[0]}
        # Run from the directory of the add_test, as ctest does.
        cmd=$(printf 'cd %q && %q' "$tests_dir" "${fields[1]}")
        if [[ ${#fields[@]} -gt 2 ]]; then
            cmd+=$(printf ' %q' "${fields[@]:2}")
        fi
        log "running $name"
        catch=0
        if [[ ${fields[1]##*/} == safetyhook-ng.tests* ]]; then
            catch=1
        fi
        run_test "$cmd" "$catch" || failed+=("$name")
    done <<<"$aggregates"

    if [[ ${#failed[@]} -gt 0 ]]; then
        log "failed: ${failed[*]}"
        exit 1
    fi
    log "all test commands passed"
    exit 0
}

if [[ $1 == --stop ]]; then
    [[ $# -eq 1 ]] || usage
    stop_vm
    exit 0
fi
if [[ $1 == --sysroot ]]; then
    [[ $# -eq 1 && ($arch == riscv64 || $arch == armv7) ]] || usage
    fetch_sysroot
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

start_vm

if [[ $arch == riscv64 || $arch == armv7 ]]; then
    run_cross "$@"
fi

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
