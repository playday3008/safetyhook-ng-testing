#!/usr/bin/env bash
# Runs the tests of a cross-built Linux preset in a local qemu-system guest.
#
#   tools/linux-vm.sh <guest> <preset> [debug|release] [ctest-args...]
#   tools/linux-vm.sh <guest> --ssh [command...]
#   tools/linux-vm.sh <guest> --stop
#
# <guest> is arm32-glibc. The preset is built beforehand, on the host or in a container
# (tools/cross-container.sh). The script boots the guest unless it runs already, syncs the checkout
# (without build/ and .git/) and build/<preset> into the guest at the absolute paths the build tree
# was configured with (CMAKE_HOME_DIRECTORY, so /src for a container build), checks that the test
# executable loads there, and runs ctest --preset <preset>-<config> in the guest's checkout.
# SHNG_TEST_REQUIRE_HARDWARE and SHNG_TEST_TIME_SCALE reach the tests when they are set.
#
# --ssh boots the guest if needed and opens a shell in it, or runs <command> there. --stop powers
# the guest off.
#
# Each guest keeps its image, kernel, initrd, disk overlay, cloud-init seed, ssh key, serial.log
# and qemu.pid under ${XDG_CACHE_HOME:-$HOME/.cache}/safetyhook-ng/linux/<guest>/, never in the
# repository. Every download is verified against its published checksum before use. A running
# guest and a provisioned overlay are reused. The exit code is ctest's, or 1 when a step before it
# fails or the guest dies.
set -euo pipefail

readonly guest_user=shng
readonly ubuntu_release=26.04
readonly ubuntu_serial=release-20261129

usage() {
    echo "usage: $0 <guest> <preset> [debug|release] [ctest-args...]" >&2
    echo "       $0 <guest> --ssh [command...]" >&2
    echo "       $0 <guest> --stop" >&2
    echo "guests: arm32-glibc" >&2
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
# machine and the kernel command line.
case $guest_name in
    arm32-glibc)
        port=2230
        # TCG, and the first boot installs packages.
        boot_timeout=3600
        distro=ubuntu
        ubuntu_arch=armhf
        qemu=(qemu-system-arm -M virt -cpu cortex-a15 -smp 4 -m 3G)
        cmdline="root=LABEL=cloudimg-rootfs ro console=ttyAMA0"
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
esac
key=$state/id_ed25519
overlay=$state/overlay.qcow2
# The base image and seed the overlay was provisioned from.
overlay_id=$state/overlay.id
seed_dir=$state/seed
seed=$state/seed.iso
pidfile=$state/qemu.pid
serial_log=$state/serial.log
# The boot id of the boot wait_ready last found stable.
ready_stamp=$state/ready-boot-id
# Written by the last provisioning command, so its presence means every earlier one ran.
readonly provisioned_marker=/var/lib/shng-provisioned

# ServerAlive ends a session whose guest stopped answering, such as a hung or panicked kernel.
# Without ControlMaster and ControlPath, a ControlPersist master from the user's ssh config cannot
# inherit the lock or outlive the run.
ssh_opts=(-i "$key" -p "$port"
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes -o AddKeysToAgent=no
    -o ControlMaster=no -o ControlPath=none
    -o ServerAliveInterval=15 -o ServerAliveCountMax=8)

guest() {
    # The command is built on this side, quoted for the guest shell.
    # shellcheck disable=SC2029
    ssh "${ssh_opts[@]}" "$guest_user@127.0.0.1" "$@"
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
    # A stale pidfile may name an unrelated process that reused the pid.
    grep -qaF "$(qopt "$overlay")" "/proc/$pid/cmdline" 2>/dev/null || return 1
    echo "$pid"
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

stop_vm() {
    local pid i
    if ! pid=$(vm_pid); then
        log "no $guest_name guest running"
        rm -f "$pidfile"
        return 0
    fi
    log "shutting down the $guest_name guest"
    guest sudo poweroff >/dev/null 2>&1 || true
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

# Downloads <url> to <file> unless it is there already. The download takes the name <file> only
# once its SHA-256 matches <want>.
fetch_verified() {
    local url=$1 file=$2 want=$3 got
    [[ -f $file ]] && return 0
    log "downloading $url"
    curl -fL --retry 3 -o "$file.part" "$url"
    got=$(sha256sum "$file.part" | awk '{ print $1 }')
    if [[ $got != "$want" ]]; then
        rm -f "$file.part"
        die "checksum mismatch for $url (got $got, want $want)"
    fi
    mv "$file.part" "$file"
}

# Prints the SHA-256 that the sha256sum-format list <sums> gives for <name>.
listed_sha256() {
    local sums=$1 name=$2 want
    # Lines read "<hash> *<name>" (binary mode) or "<hash>  <name>".
    want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1; exit }' "$sums")
    [[ -n $want ]] || die "$name is not listed in $sums"
    echo "$want"
}

fetch_ubuntu() {
    local url=https://cloud-images.ubuntu.com/releases/$ubuntu_release/$ubuntu_serial
    local prefix=$ubuntu_prefix
    local sums=$state/SHA256SUMS-$ubuntu_serial
    local unpacked_sums=$state/SHA256SUMS-$ubuntu_serial.unpacked
    download "$url/SHA256SUMS" "$sums"
    download "$url/unpacked/SHA256SUMS" "$unpacked_sums"
    fetch_verified "$url/$prefix.img" "$image" "$(listed_sha256 "$sums" "$prefix.img")"
    fetch_verified "$url/unpacked/$prefix-vmlinuz-generic" "$kernel" \
        "$(listed_sha256 "$unpacked_sums" "$prefix-vmlinuz-generic")"
    fetch_verified "$url/unpacked/$prefix-initrd-generic" "$initrd" \
        "$(listed_sha256 "$unpacked_sums" "$prefix-initrd-generic")"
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

# Creates the ssh key and the seed, and a fresh overlay unless the current one was provisioned from
# the same base image and seed (which holds the key).
prepare_disk() {
    local id
    if [[ ! -f $key ]]; then
        ssh-keygen -q -t ed25519 -N '' -C "safetyhook-ng-linux-vm-$guest_name" -f "$key"
    fi
    make_seed
    id=$({ echo "$image"; cat "$seed_dir/meta-data" "$seed_dir/user-data"; } | sha256sum)
    if [[ ! -f $overlay || ! -f $overlay_id || $(<"$overlay_id") != "$id" ]]; then
        rm -f "$overlay" "$overlay_id"
        qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$overlay" 20G
        echo "$id" >"$overlay_id"
    fi
}

boot_vm() {
    log "booting the $guest_name guest (ssh on 127.0.0.1:$port)"
    rm -f "$ready_stamp" "$serial_log"
    "${qemu[@]}" \
        -kernel "$kernel" -initrd "$initrd" -append "$cmdline" \
        -drive "file=$(qopt "$overlay"),format=qcow2,if=virtio" \
        -drive "file=$(qopt "$seed"),format=raw,if=virtio,readonly=on" \
        -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" \
        -serial "file:$(qopt "$serial_log")" \
        -display none \
        -daemonize -pidfile "$pidfile"
}

# Boots the guest unless it runs already and waits until it is ready.
start_vm() {
    mkdir -p "$state"
    if ! vm_pid >/dev/null; then
        case $distro in
            ubuntu) fetch_ubuntu ;;
        esac
        prepare_disk
        boot_vm
    fi
    wait_ready
}

# Ready means provisioned, and the same boot (by boot id) on two checks 20 s apart: cloud-init or
# a package may reboot the guest during its first boot, past the point where it first looks ready.
# A boot found stable once stays so for later runs.
wait_ready() {
    local deadline=$((SECONDS + boot_timeout)) boot again
    local check="test -f $provisioned_marker && command -v cmake >/dev/null &&"
    check+=" command -v rsync >/dev/null && cat /proc/sys/kernel/random/boot_id"
    while true; do
        if boot=$(guest "$check" 2>/dev/null); then
            if [[ -f $ready_stamp && $(<"$ready_stamp") == "$boot" ]]; then
                return
            fi
            sleep 20
            if again=$(guest "$check" 2>/dev/null) && [[ $again == "$boot" ]]; then
                echo "$boot" >"$ready_stamp"
                return
            fi
        fi
        if ! vm_pid >/dev/null; then
            die "qemu exited; see $serial_log"
        fi
        if grep -qaE 'Kernel panic - not syncing|Gave up waiting for root' "$serial_log" 2>/dev/null; then
            die "the guest kernel failed to boot; see $serial_log"
        fi
        if ((SECONDS >= deadline)); then
            die "the guest was not ready after ${boot_timeout}s; see $serial_log"
        fi
        sleep 5
    done
}

# Prints the value of <name> in the CMakeCache.txt <cache>.
cache_value() {
    sed -n "s/^$2:[A-Z]*=//p" "$1"
}

if [[ $1 == --stop ]]; then
    [[ $# -eq 1 ]] || usage
    stop_vm
    exit 0
fi
if [[ $1 == --ssh ]]; then
    shift
    start_vm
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

start_vm

rc=0
guest "$(printf 'sudo install -d -o %q -g %q %q && mkdir -p %q' \
    "$guest_user" "$guest_user" "$src_dir" "$build_dir")" || rc=$?
((rc != 255)) || lost_guest
((rc == 0)) || die "could not create $src_dir in the guest"

# -s hands the remote paths to rsync unparsed by the guest shell.
log "syncing $repo to $src_dir and $host_build to $build_dir in the guest"
rsync -a -s --delete --exclude=/build/ --exclude=/.git/ -e "$(rsync_rsh)" \
    "$repo/" "$guest_user@127.0.0.1:$src_dir/" || rc=$?
((rc == 0)) || { vm_pid >/dev/null || lost_guest; die "syncing the checkout failed"; }
# Objects, archives and the dependencies' git clones are build inputs only.
rsync -a -s --delete --exclude='*.o' --exclude='*.a' --exclude=.git/ -e "$(rsync_rsh)" \
    "$host_build/" "$guest_user@127.0.0.1:$build_dir/" || rc=$?
((rc == 0)) || { vm_pid >/dev/null || lost_guest; die "syncing the build tree failed"; }

# A binary that needs a newer glibc or a library the guest lacks fails here, once, rather than as
# every ctest entry failing to run.
out=$(guest "$(printf '%q --list-tests >/dev/null' "$build_dir/$test_exe")" 2>&1) || rc=$?
((rc != 255)) || lost_guest
((rc == 0)) ||
    die "$build_dir/$test_exe does not run in the $guest_name guest (status $rc):"$'\n'"$out"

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
if [[ $# -gt 0 ]]; then
    ctest_cmd+=$(printf ' %q' "$@")
fi
guest "$ctest_cmd" || rc=$?
((rc != 255)) || lost_guest
exit "$rc"
