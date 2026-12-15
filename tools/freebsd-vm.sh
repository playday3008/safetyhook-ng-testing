#!/usr/bin/env bash
# Builds and tests a FreeBSD preset in a local qemu VM.
#
#   tools/freebsd-vm.sh <amd64|aarch64|riscv64|armv7> <preset> [debug|release] [ctest-args...]
#   tools/freebsd-vm.sh <amd64|aarch64|riscv64|armv7> --stop
#   tools/freebsd-vm.sh <riscv64|armv7> --sysroot
#
# amd64 and aarch64 build natively in the guest and run ctest there. They boot the cloud-init
# image, which provisions itself on first boot. The aarch64 VM runs under TCG, so its tests get
# SHNG_TEST_TIME_SCALE, 4 unless set non-empty.
#
# The TCG runs here (aarch64, riscv64, armv7) are plain ctest, without the exclusions of
# tools/freebsd-guest-test.sh, the CI script.
#
# riscv64 has no cloud-init image, and building in a TCG guest would take hours. The script
# provisions the guest once over its serial console, cross-builds on the host with the
# freebsd-rv64 toolchain file against a sysroot taken from the release's base.txz, syncs the
# checkout and the build tree into the guest at the absolute paths the build tree was configured
# with, and runs ctest --preset <preset>-<config> there. FreeBSD publishes no riscv64 packages for
# 15.1, so the script cross-builds CMake from its checksum-pinned source once and copies it into
# the guest. SHNG_TEST_TIME_SCALE reaches the tests, 4 unless set non-empty, and
# SHNG_TEST_REQUIRE_HARDWARE when it is set. With --sysroot, it only fetches the sysroot the
# freebsd-rv64 toolchain file expects, and boots nothing. The EDK2 RISC-V firmware is taken from
# SHNG_EDK2_RISCV_CODE and SHNG_EDK2_RISCV_VARS when both are set, else from the first known
# location that has it.
#
# armv7 has no VM of its own: FreeBSD publishes armv7 only as a board image. It boots the aarch64
# VM (--stop stops that VM too), cross-builds with the freebsd-arm32 toolchain file and runs the
# tests as 32-bit processes under the arm64 kernel's freebsd32 layer, the way riscv64 runs them.
# The freebsd-arm32 presets run each test through tools/check-completion.sh, since that kernel
# can end a 32-bit process with exit(0) before it is done.
# Its sysroot holds the headers of the arm64 release's base.txz and the armv7 libraries of its
# lib32.txz. The arm machine headers that base.txz ships for the lib32 build lack some that the
# rest include, endian.h among them, so <machine/...> comes from the armv7 GENERICSD image, which
# the guest attaches and mounts read-only; assembling the sysroot therefore boots the VM.
#
# The release images, the sysroot, the riscv64 CMake build, the disk overlay, the firmware copies,
# the ssh key and the cloud-init seed live under ${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/
# freebsd/, never in the repository. A running VM and a provisioned overlay are reused. The exit
# code is ctest's, or that of the step that failed before it.
set -euo pipefail
# shellcheck source=tools/edk2-riscv.sh
source "$(dirname "${BASH_SOURCE[0]}")/edk2-riscv.sh"

readonly release=15.1-RELEASE
# The CMake whose ctest the riscv64 guest runs, cross-built from this source release.
readonly cmake_version=4.3.0
readonly cmake_sha256=f51b3c729f85d8dde46a92c071d2826ea6afb77d850f46894125de7cc51baa77
readonly guest_user=shng

usage() {
    echo "usage: $0 <amd64|aarch64|riscv64|armv7> <preset> [debug|release] [ctest-args...]" >&2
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
# riscv64: the staged install of build_riscv64_cmake, unpacked into the guest's /usr/local.
cmake_stage=$cache/cmake-$cmake_version-riscv64
# Written by the last provisioning command, so its presence means every earlier one ran.
readonly provisioned_marker=/var/db/shng-provisioned

# Without ControlMaster and ControlPath, a ControlPersist master from the user's ssh config cannot
# outlive the run.
ssh_opts=(-i "$key" -p "$port"
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes -o AddKeysToAgent=no
    -o ControlMaster=no -o ControlPath=none)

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
        shng_edk2_riscv_prepare "$state"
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

# riscv64: builds CMake (for its ctest) with the freebsd-rv64 toolchain file into $cmake_stage,
# unless it is there already. pkg.FreeBSD.org publishes no FreeBSD:15:riscv64 ports packages, so
# the guest cannot install cmake-core.
build_riscv64_cmake() {
    local tgz=$cache/cmake-$cmake_version.tar.gz work=$state/cmake-build
    local url=https://github.com/Kitware/CMake/releases/download/v$cmake_version
    [[ -f $cmake_stage/.complete ]] && return 0
    download "$url/cmake-$cmake_version.tar.gz" "$tgz"
    verify "$tgz" "$cmake_sha256"
    log "cross-building CMake $cmake_version for the riscv64 guest"
    rm -rf "$work" "$cmake_stage"
    mkdir -p "$work"
    tar -xzf "$tgz" -C "$work"
    cmake -S "$work/cmake-$cmake_version" -B "$work/build" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$repo/cmake/toolchains/freebsd-rv64.cmake" \
        -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local -DCMAKE_USE_OPENSSL=OFF -DBUILD_CursesDialog=OFF \
        -DBUILD_QtDialog=OFF -DBUILD_TESTING=OFF -DCMake_ENABLE_DEBUGGER=OFF \
        >"$work/configure.log" || die "configuring CMake failed; see $work/configure.log"
    cmake --build "$work/build" >"$work/build.log" ||
        die "building CMake failed; see $work/build.log"
    DESTDIR=$cmake_stage cmake --install "$work/build" --strip >/dev/null
    rm -rf "$work"
    touch "$cmake_stage/.complete"
}

# Prints the value of <name> in the CMakeCache.txt <cache>.
cache_value() {
    sed -n "s/^$2:[A-Z]*=//p" "$1"
}

# Cross-builds <preset> on the host, syncs the checkout and the build tree into the guest at the
# absolute paths the build tree was configured with, which the GOT tests' module paths, the
# runpath and ctest's generated files all name, and runs ctest --preset <preset>-<config> there.
run_cross() {
    local host_build src_dir build_dir prepare ctest_cmd scale rc=0
    fetch_sysroot
    cmake --preset "$preset"
    cmake --build --preset "$preset-$config"

    host_build=$repo/build/$preset
    src_dir=$(cache_value "$host_build/CMakeCache.txt" CMAKE_HOME_DIRECTORY)
    build_dir=$(cache_value "$host_build/CMakeCache.txt" CMAKE_CACHEFILE_DIR)
    # The test preset finds the build tree at the configure preset's binaryDir.
    [[ $build_dir == "$src_dir/build/$preset" ]] ||
        die "$host_build was configured as $build_dir, not as $src_dir/build/$preset"
    if [[ $arch == armv7 ]]; then
        # An arm64 kernel takes 32-bit binaries only on a CPU that runs AArch32 at EL0
        # (register_elf32_brand in sys/arm64/arm64/elf32_machdep.c), and lists armv7 in
        # kern.supported_archs only then (kern_mib.c).
        guest 'sysctl -n kern.supported_archs' | grep -qw armv7 ||
            die "the aarch64 VM's CPU (${qemu[*]}) does not run AArch32 at EL0"
        guest 'test -x /libexec/ld-elf32.so.1' ||
            die "the aarch64 VM has no 32-bit libraries (lib32)"
    else
        build_riscv64_cmake
        if ! guest 'ctest --version' 2>/dev/null | grep -qxF "ctest version $cmake_version"; then
            log "installing CMake $cmake_version in the riscv64 VM"
            tar -C "$cmake_stage/usr/local" -cf - . | guest_root 'tar -xf - -C /usr/local'
        fi
    fi

    # The riscv64 guest has no rsync, so the checkout (without build/ and .git/) and the build
    # tree go over as tar streams into emptied directories. Other presets' trees stay.
    log "copying $repo to $src_dir and $host_build to $build_dir in the guest"
    prepare=$(printf 'install -d -o %q -g %q %q %q' "$guest_user" "$guest_user" "$src_dir" \
        "$src_dir/build")
    prepare+=$(printf ' && find %q -mindepth 1 -maxdepth 1 ! -name build -exec rm -rf {} +' \
        "$src_dir")
    prepare+=$(printf ' && rm -rf %q && install -d -o %q -g %q %q' "$build_dir" "$guest_user" \
        "$guest_user" "$build_dir")
    guest_admin "$prepare"
    tar -C "$repo" --exclude=./build --exclude=./.git -cf - . |
        guest "$(printf 'tar -xf - -C %q' "$src_dir")"
    # Objects, archives and the dependencies' git clones are build inputs only.
    tar -C "$host_build" --exclude='*.o' --exclude='*.a' --exclude=.git -cf - . |
        guest "$(printf 'tar -xf - -C %q' "$build_dir")"

    # Both guests run under TCG, which the tests' timing bounds allow for at a scale of 4.
    scale=${SHNG_TEST_TIME_SCALE:-4}
    ctest_cmd=$(printf 'cd %q && env SHNG_TEST_TIME_SCALE=%q' "$src_dir" "$scale")
    if [[ -n ${SHNG_TEST_REQUIRE_HARDWARE+x} ]]; then
        ctest_cmd+=$(printf ' SHNG_TEST_REQUIRE_HARDWARE=%q' "$SHNG_TEST_REQUIRE_HARDWARE")
    fi
    ctest_cmd+=$(printf ' ctest --preset %q' "$preset-$config")
    if [[ $# -gt 0 ]]; then
        ctest_cmd+=$(printf ' %q' "$@")
    fi
    guest "$ctest_cmd" || rc=$?
    exit "$rc"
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

scale=
if [[ $arch == aarch64 ]]; then
    scale=$(printf ' SHNG_TEST_TIME_SCALE=%q' "${SHNG_TEST_TIME_SCALE:-4}")
fi
ctest_cmd=$(printf 'cd src && env%s ctest --preset %q' "$scale" "$preset-$config")
if [[ $# -gt 0 ]]; then
    ctest_cmd+=$(printf ' %q' "$@")
fi
rc=0
guest "$ctest_cmd" || rc=$?
exit "$rc"
