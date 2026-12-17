#!/usr/bin/env bash
# Runs the tests of a cross-built Linux preset in a local qemu-system guest.
#
#   tools/linux-vm.sh <guest> <preset> [debug|release] [ctest-args...]
#   tools/linux-vm.sh <guest> --ssh [command...]
#   tools/linux-vm.sh <guest> --stop
#
# <guest> is arm32-glibc, arm32-musl, arm64-glibc, arm64-musl, rv64-glibc or rv64-musl. The preset
# is built beforehand, on the host or in a container (tools/cross-container.sh). The script boots
# the guest unless it runs already, syncs the checkout (without build/ and .git/) and build/<preset>
# into the guest at the absolute paths the build tree was configured with (CMAKE_HOME_DIRECTORY, so
# /src for a container build), checks that the test executable loads there, and runs ctest --preset
# <preset>-<config> in the guest's checkout. A diskless guest keeps both on a tmpfs mounted at the
# checkout path, which holds one build tree at a time. ctest leaves out the cross-thread code
# modification cases that TCG does not model (tcg_cases below), the cases that measure scheduling
# time (timing_cases), in the arm32 guests also the hardware breakpoint cases that QEMU cannot run
# (rearm_cases), and the [breakpoint] and [threads] aggregates; without ctest-args the script then
# runs the aggregates itself without those cases.
# SHNG_TEST_REQUIRE_HARDWARE and SHNG_TEST_TIME_SCALE reach the tests when they are set.
#
# --ssh boots the guest if needed and opens a shell in it, or runs <command> there. --stop powers
# the guest off.
#
# Each guest keeps its image, kernel, initrd (and modloop or ISO), disk overlay, cloud-init seed,
# ssh key, firmware copies, serial.log and qemu.pid under
# ${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/linux/<guest>/, never in the repository. Every
# download is verified against its published checksum before use. rv64-glibc boots the EDK2 RISC-V
# firmware, found as tools/edk2-riscv.sh describes (SHNG_EDK2_RISCV_CODE, SHNG_EDK2_RISCV_VARS),
# and arm64-glibc the EDK2 AArch64 firmware (SHNG_EDK2_AARCH64_CODE, SHNG_EDK2_AARCH64_VARS).
# A running guest and a provisioned overlay are reused. A test run holds the lock file there, so a
# second run against the same guest fails at once instead of interleaving with the first; --ssh
# holds it only while it boots the guest, and releases it before the session starts. The exit code
# is ctest's, or 1 when a step before it fails or the guest dies.
set -euo pipefail
# shellcheck source=tools/edk2-riscv.sh
source "$(dirname "${BASH_SOURCE[0]}")/edk2-riscv.sh"

readonly ubuntu_release=26.04
readonly ubuntu_serial=release-20261129
readonly debian_release=13
readonly debian_codename=trixie
readonly debian_serial=20261209-2687
readonly alpine_branch=v3.25
readonly alpine_release=3.25.0

usage() {
    echo "usage: $0 <guest> <preset> [debug|release] [ctest-args...]" >&2
    echo "       $0 <guest> --ssh [command...]" >&2
    echo "       $0 <guest> --stop" >&2
    echo "guests: arm32-glibc arm32-musl arm64-glibc arm64-musl rv64-glibc rv64-musl" >&2
    exit 2
}

log() {
    echo "linux-vm: $*" >&2
}

die() {
    log "$*"
    exit 1
}

[[ $# -ge 2 ]] || usage
guest_name=$1
shift

# Per guest: the ssh port, how long the first boot may take, where its files come from, the qemu
# machine, its nic and disk device models (no disk model: diskless), the firmware it boots (none:
# qemu loads the kernel and initrd), the kernel command line, the unprivileged user that syncs and
# runs the tests, and the login that checks, sets up, prepares and stops the guest with the command
# that runs a command as root (empty when that login is root).
firmware=
case $guest_name in
    arm32-glibc)
        port=2230
        # TCG, and the first boot installs packages.
        boot_timeout=3600
        distro=ubuntu
        ubuntu_arch=armhf
        qemu=(qemu-system-arm -M virt -cpu cortex-a15 -smp 4 -m 3G)
        nic_model=virtio-net-pci
        disk_model=virtio-blk-pci
        cmdline="root=LABEL=cloudimg-rootfs ro console=ttyAMA0"
        guest_user=shng
        admin_user=shng
        as_root=sudo
        ;;
    arm32-musl)
        port=2231
        # TCG, and every boot installs packages.
        boot_timeout=1800
        distro=alpine
        alpine_arch=armv7
        alpine_media=netboot
        console=ttyAMA0
        # The driver of the machine's RTC, a module the initramfs lacks.
        rtc_module=rtc-pl031
        # The kernel has no LPAE, so it cannot reach what virt places above 4 GiB otherwise. 3 GiB
        # is what fits below that, and the tmpfs needs it for a preset's Debug and Release trees.
        # shellcheck disable=SC2054
        qemu=(qemu-system-arm -M virt,highmem=off -cpu cortex-a15 -smp 4 -m 3G)
        # The kernel has no PCI host driver for virt.
        nic_model=virtio-net-device
        disk_model=
        # Set at boot: it names the port the modloop and the ssh key are served on.
        cmdline=
        guest_user=shng
        # The netboot system has only root until the boot setup adds the test user.
        admin_user=root
        as_root=
        ;;
    arm64-glibc)
        port=2232
        # TCG, and the first boot installs packages.
        boot_timeout=3600
        distro=ubuntu
        ubuntu_arch=arm64
        # neoverse-n2 has no LPA2, with which EDK2 hangs under TCG; it is the core of GitHub's
        # arm64 runners.
        qemu=(qemu-system-aarch64 -M virt -cpu neoverse-n2 -smp 4 -m 4G)
        nic_model=virtio-net-pci
        disk_model=virtio-blk-pci
        # GRUB on the image's EFI partition boots the image's kernel with its own command line.
        firmware=edk2-aarch64
        cmdline=
        guest_user=shng
        admin_user=shng
        as_root=sudo
        ;;
    arm64-musl)
        port=2233
        # TCG, and every boot installs packages.
        boot_timeout=1800
        distro=alpine
        alpine_arch=aarch64
        alpine_media=netboot
        console=ttyAMA0
        # The machine's RTC driver is built in.
        rtc_module=
        qemu=(qemu-system-aarch64 -M virt -cpu neoverse-n2 -smp 4 -m 4G)
        nic_model=virtio-net-pci
        disk_model=
        # Set at boot: it names the port the modloop and the ssh key are served on.
        cmdline=
        guest_user=shng
        # The netboot system has only root until the boot setup adds the test user.
        admin_user=root
        as_root=
        ;;
    rv64-glibc)
        port=2234
        # TCG, and the first boot installs packages.
        boot_timeout=3600
        distro=debian
        debian_arch=riscv64
        # With ACPI on, EDK2 hands the kernel no device tree, so it finds no RTC and the clock
        # starts months in the past until NTP corrects it, which apt may run before.
        qemu=(qemu-system-riscv64 -M "virt,acpi=off" -cpu rv64 -smp 4 -m 4G)
        nic_model=virtio-net-pci
        disk_model=virtio-blk-pci
        # GRUB on the image's EFI partition boots the image's kernel with its own command line.
        firmware=edk2-riscv
        cmdline=
        guest_user=shng
        admin_user=shng
        as_root=sudo
        ;;
    rv64-musl)
        port=2235
        # TCG, and every boot installs packages.
        boot_timeout=1800
        distro=alpine
        alpine_arch=riscv64
        alpine_media=standard
        console=ttyS0
        # The machine's RTC driver is built in.
        rtc_module=
        qemu=(qemu-system-riscv64 -M virt -cpu rv64 -smp 4 -m 4G)
        nic_model=virtio-net-pci
        disk_model=
        # Set at boot: it names the port the ssh key is served on.
        cmdline=
        guest_user=shng
        # The diskless system has only root until the boot setup adds the test user.
        admin_user=root
        as_root=
        ;;
    *)
        usage
        ;;
esac

state=${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/linux/$guest_name
# The cached names carry the release, so a new pin downloads afresh.
case $distro in
    ubuntu)
        ubuntu_prefix=ubuntu-$ubuntu_release-server-cloudimg-$ubuntu_arch
        image=$state/$ubuntu_prefix-$ubuntu_serial.img
        kernel=$state/$ubuntu_prefix-$ubuntu_serial-vmlinuz
        initrd=$state/$ubuntu_prefix-$ubuntu_serial-initrd
        ;;
    debian)
        image=$state/debian-$debian_release-generic-$debian_arch-$debian_serial.qcow2
        ;;
    alpine)
        alpine_prefix=alpine-$alpine_media-$alpine_release-$alpine_arch
        initrd=$state/$alpine_prefix-initramfs-lts
        case $alpine_media in
            netboot)
                kernel=$state/$alpine_prefix-vmlinuz-lts
                modloop=$state/$alpine_prefix-modloop-lts
                ;;
            standard)
                iso=$state/$alpine_prefix.iso
                # Unpacked from vmlinuz-lts, a gzipped Image, which qemu's riscv loader cannot load.
                kernel=$state/$alpine_prefix-Image-lts
                ;;
        esac
        ;;
esac
key=$state/id_ed25519
overlay=$state/overlay.qcow2
# The base image and seed the overlay was provisioned from.
overlay_id=$state/overlay.id
seed_dir=$state/seed
seed=$state/seed.iso
# What a netboot guest fetches from the host while it boots.
www_dir=$state/www
http_log=$state/http.log
pidfile=$state/qemu.pid
serial_log=$state/serial.log
# The boot id of the boot wait_ready last found stable.
ready_stamp=$state/ready-boot-id
lockfile=$state/lock
# Written by the last provisioning command, so its presence means every earlier one ran.
readonly provisioned_marker=/var/lib/shng-provisioned
# A guest shell snippet that exits 1 while provisioning runs, and prints why and exits 3 when it
# ended without making the guest usable; a command run as root once per boot, when the boot is
# found stable; and whether the guest boots over the network from files this run serves.
boot_setup=
netboot=
case $distro in
    ubuntu | debian)
        provisioned_check="if ! test -f $provisioned_marker; then"
        provisioned_check+=" cloud-init status 2>/dev/null | grep -qx 'status: error' &&"
        provisioned_check+=" { echo 'cloud-init failed (cloud-init status: error)'; exit 3; };"
        provisioned_check+=" exit 1; fi"
        ;;
    alpine)
        # The initramfs installs the packages before init starts sshd.
        provisioned_check=
        # Without its RTC driver, init falls back to swclock, which starts at the build date.
        # Synced mtimes would lie in the guest's future.
        boot_setup="${rtc_module:+modprobe $rtc_module && hwclock -s && }"
        # A kernel with no driver for the machine's RTC (arm64) leaves it so, and the guest takes
        # the host's time.
        boot_setup+="{ [ -e /sys/class/rtc/rtc0 ] || date -u -s @@NOW@; } && "
        boot_setup+="sysctl -qw kernel.perf_event_paranoid=2"
        # The test user logs in with root's key and may use doas without a password, as the
        # glibc guests' user may use sudo. OpenSSH refuses any login to an account whose password
        # field starts with '!', which is how adduser -D leaves it.
        boot_setup+=" && { id $guest_user >/dev/null 2>&1 || adduser -D $guest_user; }"
        boot_setup+=" && sed -i 's/^$guest_user:!:/$guest_user:*:/' /etc/shadow"
        boot_setup+=" && install -d -m 700 -o $guest_user -g $guest_user /home/$guest_user/.ssh"
        boot_setup+=" && install -m 600 -o $guest_user -g $guest_user /root/.ssh/authorized_keys"
        boot_setup+=" /home/$guest_user/.ssh/authorized_keys"
        boot_setup+=" && echo 'permit nopass $guest_user' >/etc/doas.d/$guest_user.conf"
        netboot=1
        ;;
esac

# ServerAlive ends a session whose guest stopped answering, such as a hung or panicked kernel.
# Without ControlMaster and ControlPath, a ControlPersist master from the user's ssh config cannot
# inherit the lock or outlive the run.
ssh_opts=(-i "$key" -p "$port"
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes -o AddKeysToAgent=no
    -o ControlMaster=no -o ControlPath=none
    -o ServerAliveInterval=15 -o ServerAliveCountMax=8)

# Runs <command> in the guest as <user>.
ssh_as() {
    local user=$1
    shift
    # The command is built on this side, quoted for the guest shell. -n keeps ssh from consuming
    # the caller's stdin, which no command run through here reads.
    # shellcheck disable=SC2029
    ssh -n "${ssh_opts[@]}" "$user@127.0.0.1" "$@"
}

guest() {
    ssh_as "$guest_user" "$@"
}

admin() {
    ssh_as "$admin_user" "$@"
}

# Prints the ssh command line for rsync -e, which splits on spaces and honors single quotes, a
# doubled one standing for itself.
rsync_rsh() {
    local arg q="'" out=ssh
    for arg in "${ssh_opts[@]}"; do
        out+=" '${arg//$q/$q$q}'"
    done
    printf '%s' "$out"
}

# Escapes the commas of a qemu option value.
qopt() {
    printf '%s' "${1//,/,,}"
}

vm_pid() {
    local pid
    [[ -f $pidfile ]] || return 1
    pid=$(<"$pidfile")
    [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null || return 1
    # A stale pidfile may name an unrelated process that reused the pid. A zombie has an empty
    # cmdline.
    grep -qaF "$pidfile" "/proc/$pid/cmdline" 2>/dev/null || return 1
    echo "$pid"
}

# Exits after rsync to the guest failed with status <rc>, during <what>.
sync_failed() {
    vm_pid >/dev/null || lost_guest
    die "$2 failed (rsync status $1); see $serial_log"
}

# Exits after an ssh session to the guest broke (ssh's status 255), saying whether qemu is gone.
# qemu closes the forwarded connection before its process is gone, so it gets a few seconds.
lost_guest() {
    local i
    for ((i = 0; i < 10; i++)); do
        vm_pid >/dev/null || die "qemu exited during the run; see $serial_log"
        sleep 0.5
    done
    die "lost the ssh connection to the guest; see $serial_log"
}

# Waits up to <seconds> for qemu (<pid>) to be gone; fails if it still runs. A killed qemu takes a
# while to release the guest's memory, and its cmdline reads empty meanwhile.
wait_qemu_exit() {
    local i state
    for ((i = 0; i <= $2 * 2; i++)); do
        state=$(awk '{ print $3 }' "/proc/$1/stat" 2>/dev/null) || return 0
        [[ $state != Z ]] || return 0
        ((i == $2 * 2)) || sleep 0.5
    done
    return 1
}

stop_vm() {
    local pid
    if ! pid=$(vm_pid); then
        log "no $guest_name guest running"
        rm -f "$pidfile"
        return 0
    fi
    if [[ -n $netboot && ! -f $ready_stamp ]]; then
        # Its sshd may never come up, and it has no disk to shut down cleanly.
        log "the $guest_name guest never became ready, terminating qemu"
        kill_qemu "$pid"
    else
        log "shutting down the $guest_name guest"
        admin "${as_root:+$as_root }poweroff" >/dev/null 2>&1 || true
        if ! wait_qemu_exit "$pid" 300; then
            log "the guest did not power off, terminating qemu"
            kill_qemu "$pid"
        fi
    fi
    rm -f "$pidfile"
}

# Sends qemu (<pid>) SIGTERM, and SIGKILL if it still runs 10 s later.
kill_qemu() {
    kill -TERM "$1" 2>/dev/null || true
    if ! wait_qemu_exit "$1" 10; then
        log "qemu did not exit, killing it"
        kill -KILL "$1" 2>/dev/null || true
        wait_qemu_exit "$1" 10 || die "qemu (pid $1) survived SIGKILL"
    fi
}

# Downloads <url> to <file> unless it is there already.
download() {
    local url=$1 file=$2
    [[ -f $file ]] && return 0
    log "downloading $url"
    curl -fL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
}

# Downloads <url> to <file> unless it is there already. The download takes the name <file> only
# once its checksum, computed by <sum-command> (sha256sum, sha512sum), matches the one the list
# <sums>, in that command's output format, gives for <name>.
fetch_verified() {
    local url=$1 file=$2 sumcmd=$3 sums=$4 name=$5 want got
    [[ -f $file ]] && return 0
    # Lines read "<hash> *<name>" (binary mode) or "<hash>  <name>".
    want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1; exit }' "$sums")
    [[ -n $want ]] || die "$name is not listed in $sums"
    log "downloading $url"
    curl -fL --retry 3 -o "$file.part" "$url"
    got=$("$sumcmd" "$file.part" | awk '{ print $1 }')
    if [[ $got != "$want" ]]; then
        rm -f "$file.part"
        die "checksum mismatch for $url (got $got, want $want)"
    fi
    mv "$file.part" "$file"
}

# The netboot directory publishes no checksums, so the files come from the release's netboot
# tarball, which has a published .sha512.
fetch_alpine_netboot() {
    local url=https://dl-cdn.alpinelinux.org/alpine/$alpine_branch/releases/$alpine_arch
    local tarball=$state/$alpine_prefix.tar.gz tmp=$state/netboot f
    [[ -f $kernel && -f $initrd && -f $modloop ]] && return 0
    download "$url/$alpine_prefix.tar.gz.sha512" "$tarball.sha512"
    fetch_verified "$url/$alpine_prefix.tar.gz" "$tarball" sha512sum "$tarball.sha512" \
        "$alpine_prefix.tar.gz"
    rm -rf "$tmp"
    mkdir "$tmp"
    tar -xzf "$tarball" -C "$tmp" boot/vmlinuz-lts boot/initramfs-lts boot/modloop-lts
    for f in vmlinuz-lts initramfs-lts modloop-lts; do
        mv "$tmp/boot/$f" "$state/$alpine_prefix-$f"
    done
    rm -rf "$tmp" "$tarball"
}

# The guest boots with the release's standard ISO as its boot media; the kernel and initramfs come
# from it.
fetch_alpine_standard() {
    local url=https://dl-cdn.alpinelinux.org/alpine/$alpine_branch/releases/$alpine_arch
    local tmp=$state/iso-boot out
    download "$url/$alpine_prefix.iso.sha512" "$iso.sha512"
    fetch_verified "$url/$alpine_prefix.iso" "$iso" sha512sum "$iso.sha512" "$alpine_prefix.iso"
    [[ -f $kernel && -f $initrd ]] && return 0
    command -v xorriso >/dev/null || die "xorriso is needed to unpack $iso"
    rm -rf "$tmp"
    mkdir "$tmp"
    out=$(xorriso -osirrox on -indev "$iso" -extract /boot/vmlinuz-lts "$tmp/vmlinuz-lts" \
        -extract /boot/initramfs-lts "$tmp/initramfs-lts" 2>&1) ||
        die "could not unpack the kernel and initramfs from $iso:"$'\n'"$out"
    gzip -dc "$tmp/vmlinuz-lts" >"$tmp/Image-lts"
    mv "$tmp/initramfs-lts" "$initrd"
    mv "$tmp/Image-lts" "$kernel"
    rm -rf "$tmp"
}

fetch_debian() {
    local url=https://cloud.debian.org/images/cloud/$debian_codename/$debian_serial
    local sums=$state/SHA512SUMS-$debian_serial
    download "$url/SHA512SUMS" "$sums"
    fetch_verified "$url/${image##*/}" "$image" sha512sum "$sums" "${image##*/}"
}

fetch_ubuntu() {
    local url=https://cloud-images.ubuntu.com/releases/$ubuntu_release/$ubuntu_serial
    local prefix=$ubuntu_prefix
    local sums=$state/SHA256SUMS-$ubuntu_serial
    local unpacked_sums=$state/SHA256SUMS-$ubuntu_serial.unpacked
    download "$url/SHA256SUMS" "$sums"
    fetch_verified "$url/$prefix.img" "$image" sha256sum "$sums" "$prefix.img"
    # The firmware boots the image's own kernel.
    [[ -z $firmware ]] || return 0
    download "$url/unpacked/SHA256SUMS" "$unpacked_sums"
    fetch_verified "$url/unpacked/$prefix-vmlinuz-generic" "$kernel" \
        sha256sum "$unpacked_sums" "$prefix-vmlinuz-generic"
    fetch_verified "$url/unpacked/$prefix-initrd-generic" "$initrd" \
        sha256sum "$unpacked_sums" "$prefix-initrd-generic"
}

make_seed() {
    local dir=$seed_dir
    rm -rf "$dir"
    mkdir -p "$dir"
    cat >"$dir/meta-data" <<EOF
instance-id: safetyhook-ng-$guest_name
local-hostname: shng-$guest_name
EOF
    # Quoted delimiter: nothing below is expanded; the user, the marker and the key are substituted
    # after.
    # bootcmd runs early on every boot, before snapd or an apt timer can take the dpkg lock.
    cat >"$dir/user-data" <<'EOF'
#cloud-config
users:
  - name: @USER@
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - @PUBKEY@
bootcmd:
  - systemctl mask --now snapd.service snapd.socket snapd.seeded.service unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer || true
package_update: true
packages:
  - cmake
  - rsync
write_files:
  - path: /etc/sysctl.d/60-safetyhook-ng.conf
    content: |
      kernel.perf_event_paranoid = 2
runcmd:
  - sysctl -p /etc/sysctl.d/60-safetyhook-ng.conf
  - touch @MARKER@
EOF
    sed -i -e "s|@USER@|$guest_user|" -e "s|@MARKER@|$provisioned_marker|" \
        -e "s|@PUBKEY@|$(<"$key.pub")|" "$dir/user-data"
    if command -v xorriso >/dev/null; then
        xorriso -as mkisofs -quiet -o "$seed" -V cidata -J -r "$dir"
    elif command -v genisoimage >/dev/null; then
        genisoimage -quiet -o "$seed" -V cidata -J -r "$dir"
    else
        die "neither xorriso nor genisoimage is installed"
    fi
}

# Creates the seed, and a fresh overlay unless the current one was provisioned from the same base
# image and seed (which holds the key).
prepare_disk() {
    local id
    make_seed
    id=$({ echo "$image"; cat "$seed_dir/meta-data" "$seed_dir/user-data"; } | sha256sum)
    if [[ ! -f $overlay || ! -f $overlay_id || $(<"$overlay_id") != "$id" ]]; then
        rm -f "$overlay" "$overlay_id"
        qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$overlay" 20G
        echo "$id" >"$overlay_id"
    fi
}

# Serves <dir> over HTTP on a free port of the host's loopback, which qemu's user network shows the
# guest as 10.0.2.2, and sets http_port.
serve_http() {
    local i
    # The server must not keep the lock should this run die without stopping it.
    python3 -I -u -m http.server 0 --bind 127.0.0.1 --directory "$1" \
        >"$http_log" 2>&1 {lock_fd}>&- &
    http_pid=$!
    for ((i = 0; i < 100; i++)); do
        http_port=$(sed -n 's/^Serving HTTP on [^ ]* port \([0-9]*\) .*/\1/p' "$http_log")
        [[ -z $http_port ]] || return 0
        kill -0 "$http_pid" 2>/dev/null || break
        sleep 0.1
    done
    die "the HTTP server did not start; see $http_log"
}

stop_http() {
    [[ -n ${http_pid-} ]] || return 0
    kill "$http_pid" 2>/dev/null || true
    wait "$http_pid" 2>/dev/null || true
    http_pid=
}

# Serves the modloop (unless the guest boots from the ISO, which holds it) and the ssh key for the
# guest's boot and sets the kernel command line: the initramfs installs the packages and sshd from
# the repository (over http, as it has no CA certificates; apk checks the index signature and the
# package hashes), and the booted system fetches the modloop and root's authorized_keys from the
# host. A literal key cannot go on the command line, since the initramfs splits it at spaces.
serve_netboot() {
    rm -rf "$www_dir"
    mkdir "$www_dir"
    if [[ -n ${modloop-} ]]; then
        ln "$modloop" "$www_dir/modloop-lts"
    fi
    cp "$key.pub" "$www_dir/authorized_keys"
    serve_http "$www_dir"
    local host=http://10.0.2.2:$http_port
    cmdline="console=$console ip=dhcp"
    cmdline+=" alpine_repo=http://dl-cdn.alpinelinux.org/alpine/$alpine_branch/main"
    cmdline+="${modloop:+ modloop=$host/modloop-lts} ssh_key=$host/authorized_keys"
    cmdline+=" pkgs=libstdc++,cmake,rsync,doas"
}

# Copies the EDK2 AArch64 firmware (64 MiB flash banks, as the virt machine requires) into the
# state directory as tools/edk2-riscv.sh does for RISC-V: edk2-code.fd and edk2-vars-template.fd.
prepare_edk2_aarch64() {
    local code vars dir
    [[ -f $state/edk2-code.fd && -f $state/edk2-vars-template.fd ]] && return 0
    if [[ -n ${SHNG_EDK2_AARCH64_CODE:-} || -n ${SHNG_EDK2_AARCH64_VARS:-} ]]; then
        code=${SHNG_EDK2_AARCH64_CODE:-}
        vars=${SHNG_EDK2_AARCH64_VARS:-}
        [[ -f $code && -f $vars ]] ||
            die "SHNG_EDK2_AARCH64_CODE and SHNG_EDK2_AARCH64_VARS must both name existing files"
    else
        # Fedora (edk2-aarch64), Debian and Ubuntu (qemu-efi-aarch64).
        for dir in /usr/share/edk2/aarch64 /usr/share/AAVMF; do
            if [[ -f $dir/QEMU_EFI-pflash.raw && -f $dir/vars-template-pflash.raw ]]; then
                code=$dir/QEMU_EFI-pflash.raw
                vars=$dir/vars-template-pflash.raw
                break
            elif [[ -f $dir/AAVMF_CODE.fd && -f $dir/AAVMF_VARS.fd ]]; then
                code=$dir/AAVMF_CODE.fd
                vars=$dir/AAVMF_VARS.fd
                break
            fi
        done
        [[ -n ${code-} ]] ||
            die "no EDK2 AArch64 firmware found in /usr/share/edk2/aarch64 or /usr/share/AAVMF;" \
                "install it (edk2-aarch64 on Fedora, qemu-efi-aarch64 on Debian) or set" \
                "SHNG_EDK2_AARCH64_CODE and SHNG_EDK2_AARCH64_VARS"
    fi
    log "using EDK2 firmware $code"
    cp "$code" "$state/edk2-code.fd.part"
    cp "$vars" "$state/edk2-vars-template.fd.part"
    truncate -s 64M "$state/edk2-code.fd.part" "$state/edk2-vars-template.fd.part"
    mv "$state/edk2-code.fd.part" "$state/edk2-code.fd"
    mv "$state/edk2-vars-template.fd.part" "$state/edk2-vars-template.fd"
}

boot_vm() {
    local boot disks=()
    if [[ -n $firmware ]]; then
        # The firmware follows QEMU's boot order, where bootindex puts the disk first.
        cp "$state/edk2-vars-template.fd" "$state/edk2-vars.fd"
        boot=(-drive "if=pflash,unit=0,format=raw,readonly=on,file=$(qopt "$state/edk2-code.fd")"
            -drive "if=pflash,unit=1,format=raw,file=$(qopt "$state/edk2-vars.fd")")
    else
        boot=(-kernel "$kernel" -initrd "$initrd" -append "$cmdline")
    fi
    if [[ -n $disk_model ]]; then
        disks=(-drive "file=$(qopt "$overlay"),format=qcow2,if=none,id=disk0"
            -device "$disk_model,drive=disk0${firmware:+,bootindex=0}"
            -drive "file=$(qopt "$seed"),format=raw,if=none,id=seed,readonly=on"
            -device "$disk_model,drive=seed")
    fi
    if [[ -n ${iso-} ]]; then
        # The initramfs mounts it as the boot media, and the booted system's modloop comes from it.
        disks+=(-drive "file=$(qopt "$iso"),format=raw,if=none,id=cd0,media=cdrom,readonly=on"
            -device "virtio-scsi-pci,id=scsi0" -device "scsi-cd,bus=scsi0.0,drive=cd0")
    fi
    log "booting the $guest_name guest (ssh on 127.0.0.1:$port)"
    rm -f "$ready_stamp"
    # The previous boot's console stays readable when a boot that never became ready is followed
    # by another.
    if [[ -f $serial_log ]]; then
        mv -f "$serial_log" "$state/serial.prev.log"
    fi
    # qemu outlives this run, so it must not inherit the lock.
    "${qemu[@]}" \
        "${boot[@]}" \
        "${disks[@]}" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$port-:22" -device "$nic_model,netdev=net0" \
        -serial "file:$(qopt "$serial_log")" \
        -display none \
        -daemonize -pidfile "$pidfile" {lock_fd}>&-
}

# Takes the guest's lock without waiting; fails if another run holds it.
take_lock() {
    mkdir -p "$state"
    exec {lock_fd}>>"$lockfile"
    flock -n "$lock_fd"
}

# Boots the guest unless it runs already and waits until it is ready. A netboot guest whose boot
# never became ready is booted afresh: its command line names the port of a server that is gone.
start_vm() {
    local pid booted=
    if [[ -n $netboot && ! -f $ready_stamp ]] && pid=$(vm_pid); then
        log "the $guest_name guest never became ready, booting it afresh"
        kill_qemu "$pid"
        rm -f "$pidfile"
    fi
    if ! vm_pid >/dev/null; then
        if [[ ! -f $key ]]; then
            ssh-keygen -q -t ed25519 -N '' -C "safetyhook-ng-linux-vm-$guest_name" -f "$key"
        fi
        case $distro in
            ubuntu)
                fetch_ubuntu
                prepare_disk
                ;;
            debian)
                fetch_debian
                prepare_disk
                ;;
            alpine)
                command -v python3 >/dev/null || die "python3 is needed to serve the netboot files"
                if [[ $alpine_media == netboot ]]; then
                    fetch_alpine_netboot
                else
                    fetch_alpine_standard
                fi
                serve_netboot
                ;;
        esac
        case $firmware in
            edk2-riscv) shng_edk2_riscv_prepare "$state" ;;
            edk2-aarch64) prepare_edk2_aarch64 ;;
        esac
        boot_vm
        booted=1
        [[ -z $netboot ]] || unready_boot=1
    fi
    wait_ready "$booted"
    unready_boot=
    stop_http
}

# Stops the HTTP server, and a netboot guest this run booted that is not ready yet. Run by the
# EXIT trap.
# shellcheck disable=SC2329
on_exit() {
    local pid
    stop_http
    if [[ -n ${unready_boot-} ]]; then
        unready_boot=
        if pid=$(vm_pid); then
            log "stopping the $guest_name guest, which never became ready"
            kill_qemu "$pid"
        fi
        rm -f "$pidfile"
    fi
}

# Sets boot_id to the guest's boot id once provisioning finished and the tools are there. Fails
# while the guest is not reachable or still provisions, and exits when provisioning ended without
# the tools.
ready_check() {
    local check out rc=0
    check="${provisioned_check:+$provisioned_check; }for t in cmake rsync; do"
    check+=" command -v \$t >/dev/null || { echo \"\$t is not installed\"; exit 3; }; done;"
    check+=" cat /proc/sys/kernel/random/boot_id"
    out=$(admin "$check" 2>/dev/null) || rc=$?
    ((rc != 3)) || die "provisioning the $guest_name guest failed: $out; see $serial_log"
    ((rc == 0)) || return 1
    boot_id=$out
}

# Serial console lines after which a boot cannot become ready.
boot_failure='Kernel panic - not syncing|Gave up waiting for root'
boot_failure+='|emergency recovery shell|packages install completed with errors'
readonly boot_failure
# One line naming what a moving package branch may change between boots.
# shellcheck disable=SC2016
versions='printf "kernel %s, %s, %s\n" "$(uname -r)" "$(cmake --version | head -n 1)"'
# shellcheck disable=SC2016
versions+=' "$(rsync --version | head -n 1 | tr -s " ")"'
readonly versions

# Ready means provisioned, and the same boot (by boot id) on two checks 20 s apart: cloud-init or
# a package may reboot the guest during its first boot, past the point where it first looks ready.
# A boot found stable once stays so for later runs. A non-empty <booted> says this run booted the
# guest, which it then stops when the guest is not ready in time.
wait_ready() {
    local booted=$1 deadline=$((SECONDS + boot_timeout)) boot pid
    while true; do
        if ready_check; then
            boot=$boot_id
            if [[ -f $ready_stamp && $(<"$ready_stamp") == "$boot" ]]; then
                return
            fi
            sleep 20
            if ready_check && [[ $boot_id == "$boot" ]]; then
                if [[ -n $boot_setup ]]; then
                    admin "${boot_setup//@NOW@/$(date +%s)}" >/dev/null ||
                        die "setting up the $guest_name guest failed; see $serial_log"
                fi
                log "$guest_name guest: $(admin "$versions" 2>/dev/null)"
                echo "$boot" >"$ready_stamp"
                return
            fi
        fi
        if ! vm_pid >/dev/null; then
            die "qemu exited; see $serial_log"
        fi
        if grep -qaE "$boot_failure" "$serial_log" 2>/dev/null; then
            if pid=$(vm_pid); then
                kill_qemu "$pid"
            fi
            rm -f "$pidfile"
            die "the guest failed to boot; see $serial_log"
        fi
        if ((SECONDS >= deadline)); then
            if [[ -n $booted ]] && pid=$(vm_pid); then
                kill_qemu "$pid"
                rm -f "$pidfile"
            fi
            log "the last lines of $serial_log:"
            tail -n 40 "$serial_log" 2>/dev/null | tr -cd '\11\12\40-\176' >&2 || true
            die "the guest was not ready after ${boot_timeout}s; see $serial_log"
        fi
        sleep 5
    done
}

# Prints the value of <name> in the CMakeCache.txt <cache>.
cache_value() {
    sed -n "s/^$2:[A-Z]*=//p" "$1"
}

trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $1 == --stop ]]; then
    [[ $# -eq 1 ]] || usage
    stop_vm
    exit 0
fi
if [[ $1 == --ssh ]]; then
    shift
    # A shell may join a guest that a run is using, but only that run boots it. The session itself
    # does not hold the lock, so it does not block runs.
    if take_lock; then
        start_vm
    else
        vm_pid >/dev/null || die "another run is booting the $guest_name guest (lock $lockfile)"
    fi
    exec {lock_fd}>&-
    if [[ $# -eq 0 ]]; then
        exec ssh -t "${ssh_opts[@]}" "$guest_user@127.0.0.1"
    fi
    exec ssh "${ssh_opts[@]}" "$guest_user@127.0.0.1" "$@"
fi

preset=$1
shift
config=debug
if [[ $# -gt 0 && ($1 == debug || $1 == release) ]]; then
    config=$1
    shift
fi

# The script passes its own -E, and a second one replaces it, which would run the cases it leaves
# out.
for arg in "$@"; do
    case $arg in
        -E | --exclude-regex | --exclude-regex=*)
            die "$arg replaces the exclusion this script passes to ctest; select tests with -R instead"
            ;;
    esac
done

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
host_build=$repo/build/$preset
[[ -f $host_build/CMakeCache.txt ]] ||
    die "$host_build is not configured; build it first (tools/cross-container.sh $preset $config)"
src_dir=$(cache_value "$host_build/CMakeCache.txt" CMAKE_HOME_DIRECTORY)
build_dir=$(cache_value "$host_build/CMakeCache.txt" CMAKE_CACHEFILE_DIR)
# The test preset finds the build tree at the configure preset's binaryDir.
[[ $build_dir == "$src_dir/build/$preset" ]] ||
    die "$host_build was configured as $build_dir, not as $src_dir/build/$preset"
test_exe=tests/${config^}/safetyhook-ng.tests
[[ -x $host_build/$test_exe ]] ||
    die "$host_build/$test_exe does not exist;" \
        "build it first (tools/cross-container.sh $preset $config)"

take_lock || die "another run is using the $guest_name guest (lock $lockfile)"
start_vm

priv=${as_root:+$as_root }
prepare=
if [[ -z $disk_model ]]; then
    # The tmpfs is sized for the checkout and this build tree as synced below, plus room for the
    # run, and must leave the guest's system some memory. Other presets' trees go first, as they
    # would take the guest's memory, and so does a tmpfs left at another checkout path.
    size=$(du -sb --exclude=.git --exclude=build "$repo" | cut -f1)
    size=$((size + $(du -sb --exclude='*.o' --exclude='*.a' --exclude=.git "$host_build" |
        cut -f1)))
    size=$((size / 1048576 + 512))
    mem=$(admin "awk '/^MemTotal:/ { print int(\$2 / 1024) }' /proc/meminfo") ||
        die "could not read the guest's memory size; see $serial_log"
    ((size + 512 <= mem)) ||
        die "the checkout and $preset need a ${size} MiB tmpfs; with 512 MiB for the system" \
            "that exceeds the guest's ${mem} MiB"
    # $m, $t and $(id ...) are the guest shell's. /proc/mounts escapes a space as \040.
    # shellcheck disable=SC2016
    prepare=$(printf 'awk %q /proc/mounts | while read -r m; do m=$(printf %%b "$m");' \
        '$1 == "shng-tree" { print $2 }')
    # shellcheck disable=SC2016
    prepare+=$(printf ' [ "$m" = %q ] || %sumount "$m"; done;' "$src_dir" "$priv")
    prepare+=$(printf ' if mountpoint -q %q; then' "$src_dir")
    # shellcheck disable=SC2016
    prepare+=$(printf ' for t in %q/*; do [ "$t" = %q ] || rm -rf "$t"; done;' \
        "$src_dir/build" "$build_dir")
    prepare+=$(printf ' %smount -o remount,size=%sm %q;' "$priv" "$size" "$src_dir")
    prepare+=$(printf ' else %smkdir -p %q && %smount -t tmpfs -o size=%sm,mode=0755' \
        "$priv" "$src_dir" "$priv" "$size")
    # shellcheck disable=SC2016
    prepare+=$(printf ',uid=$(id -u %q),gid=$(id -g %q) shng-tree %q; fi && ' \
        "$guest_user" "$guest_user" "$src_dir")
fi
prepare+=$(printf '%sinstall -d -o %q -g %q %q %q %q' "$priv" \
    "$guest_user" "$guest_user" "$src_dir" "$src_dir/build" "$build_dir")
rc=0
admin "$prepare" || rc=$?
((rc != 255)) || lost_guest
((rc == 0)) || die "could not prepare $src_dir in the guest; see $serial_log"

# -s hands the remote paths to rsync unparsed by the guest shell.
log "syncing $repo to $src_dir and $host_build to $build_dir in the guest"
rsync -a -s --delete --exclude=/build/ --exclude=/.git/ -e "$(rsync_rsh)" \
    "$repo/" "$guest_user@127.0.0.1:$src_dir/" || rc=$?
((rc == 0)) || sync_failed "$rc" "syncing the checkout"
# Objects, archives and the dependencies' git clones are build inputs only.
rsync -a -s --delete --exclude='*.o' --exclude='*.a' --exclude=.git/ -e "$(rsync_rsh)" \
    "$host_build/" "$guest_user@127.0.0.1:$build_dir/" || rc=$?
((rc == 0)) || sync_failed "$rc" "syncing the build tree"

# A binary that needs a newer glibc or a library the guest lacks fails here, once, rather than as
# every ctest entry failing to run.
out=$(guest "$(printf '%q --list-tests >/dev/null' "$build_dir/$test_exe")" 2>&1) || rc=$?
((rc != 255)) || lost_guest
((rc == 0)) ||
    die "$build_dir/$test_exe does not run in the $guest_name guest (status $rc):"$'\n'"$out"

# Every guest runs under TCG. Multi-threaded TCG can keep running a stale translation of code
# another vCPU rewrote (likely QEMU issue #4669), and no TCG models cross-thread code modification
# faithfully, so the guests leave these cases out.
tcg_cases=(
    "a return trap resumes from the thread's own entry, not the slot"
    "a hook's own trap in flight is retried and never passed on"
)
# TCG gives a guest thread no faithful share of a CPU, so a case that measures how a freeze copes
# with one starved CPU only measures the emulator there.
timing_cases=(
    "signal_stop stops threads being created on one starved CPU"
)
# QEMU does not implement AArch32 address-mismatch breakpoints, which the Linux ARM32 kernel uses
# to re-arm a hardware breakpoint after a hit, so in the arm32 guests these cases miss every hit
# after the first.
rearm_cases=()
case $guest_name in
    arm32-glibc | arm32-musl)
        rearm_cases=(
            "hardware breakpoint runs the callback without writing code"
            "a hardware breakpoint hook on syscall or pthread_sigmask does not recurse"
            "hardware trampoline_rsp = rsp at the entry returns to the caller"
            "a hardware breakpoint callback that resumes at the target runs it once"
        )
        ;;
esac
# ctest leaves out all three kinds, and the [breakpoint] and [threads] aggregates that hold them,
# which then run below without them.
left_out=("${tcg_cases[@]}" "${timing_cases[@]}" "${rearm_cases[@]}")

ctest_cmd=$(printf 'cd %q && ' "$src_dir")
envs=()
for var in SHNG_TEST_REQUIRE_HARDWARE SHNG_TEST_TIME_SCALE; do
    if [[ -n ${!var+x} ]]; then
        envs+=("$var=${!var}")
    fi
done
if [[ ${#envs[@]} -gt 0 ]]; then
    ctest_cmd+="env$(printf ' %q' "${envs[@]}") "
fi
ctest_cmd+=$(printf 'ctest --preset %q --output-on-failure' "$preset-$config")
names=
for name in "${left_out[@]}"; do
    # A pattern substitution has no backreference before bash 5.2.
    # shellcheck disable=SC2001
    names+=${names:+|}$(sed 's/[][\\^$.*+?()|]/\\&/g' <<<"$name")
done
# The shared test executable's cases carry its prefix.
ctest_cmd+=$(printf ' -E %q' "^((shared\\.)?($names)|breakpoint\\.hooks(\\.thumb)?|threads\\.linux)\$")
if [[ $# -gt 0 ]]; then
    ctest_cmd+=$(printf ' %q' "$@")
fi
guest "$ctest_cmd" || rc=$?
((rc != 255)) || lost_guest

log "left out in the $guest_name guest, where TCG does not model cross-thread code modification:"
for name in "${tcg_cases[@]}"; do
    log "  $name"
done
log "left out in the $guest_name guest, where TCG does not model scheduling time:"
for name in "${timing_cases[@]}"; do
    log "  $name"
done
if [[ ${#rearm_cases[@]} -gt 0 ]]; then
    log "left out in the $guest_name guest, where QEMU does not re-arm a hardware breakpoint:"
    for name in "${rearm_cases[@]}"; do
        log "  $name"
    done
fi
if [[ $# -gt 0 ]]; then
    log "the [breakpoint] and [threads] aggregates run only without ctest arguments"
    exit "$rc"
fi
# ctest's limit for the aggregates, from where tests/CMakeLists.txt sets it.
limit=$(sed -n 's/^set(SHNG_AGGREGATE_TEST_TIMEOUT \([0-9]*\))$/\1/p' "$repo/tests/CMakeLists.txt")
[[ -n $limit ]] || die "$repo/tests/CMakeLists.txt sets no SHNG_AGGREGATE_TEST_TIMEOUT"
without=()
for name in "${left_out[@]}"; do
    # In a Catch test spec a comma or a backslash is syntax even between quotes, and a quote ends
    # the name.
    # shellcheck disable=SC2001
    without+=("~\"$(sed 's/[\\,"]/\\&/g' <<<"$name")\"")
done
# Each run is "<tag> [env]": the arm32 guests also run [breakpoint] the way ctest runs
# breakpoint.hooks.thumb.
runs=("[breakpoint]" "[threads]")
case $guest_name in
    arm32-*) runs+=("[breakpoint] SHNG_TEST_BREAKPOINT_THUMB=1") ;;
esac
# --durations names each case that ran.
for run in "${runs[@]}"; do
    tag=${run%% *}
    extra=${run#"$tag"}
    extra=${extra# }
    log "running the $tag aggregate${extra:+ with $extra} without them"
    argv=(env "${envs[@]}")
    if [[ -n $extra ]]; then
        argv+=("$extra")
    fi
    argv+=(timeout "$limit" "$build_dir/$test_exe" "$tag" "${without[@]}" --durations yes)
    run_rc=0
    guest "$(printf 'cd %q &&' "$build_dir/tests")$(printf ' %q' "${argv[@]}")" || run_rc=$?
    ((run_rc != 255)) || lost_guest
    ((rc != 0)) || rc=$run_rc
done
exit "$rc"
