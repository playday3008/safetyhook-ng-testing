# shellcheck shell=bash
# Sourced by tools/freebsd-vm.sh and tools/linux-vm.sh. Defines shng_edk2_riscv_prepare, which
# copies the EDK2 RISC-V firmware a qemu-system-riscv64 virt guest boots from into a VM's state
# directory, and uses the caller's log and die.
#
#   shng_edk2_riscv_prepare <dir>
#
# leaves <dir>/edk2-code.fd and <dir>/edk2-vars-template.fd, padded to the 32 MiB the virt
# machine's flash banks require. The caller boots each time from a fresh copy of the variable
# store template: a store kept across boots puts the EFI shell ahead of the disk. The firmware is
# taken from SHNG_EDK2_RISCV_CODE and SHNG_EDK2_RISCV_VARS when both are set, else from the first
# known location that has it. Copies made earlier are kept.

# Sets shng_edk2_riscv_fw to the code and variable store images.
shng_edk2_riscv_find() {
    local dir
    if [[ -n ${SHNG_EDK2_RISCV_CODE:-} || -n ${SHNG_EDK2_RISCV_VARS:-} ]]; then
        [[ -f ${SHNG_EDK2_RISCV_CODE:-} && -f ${SHNG_EDK2_RISCV_VARS:-} ]] ||
            die "SHNG_EDK2_RISCV_CODE and SHNG_EDK2_RISCV_VARS must both name existing files"
        shng_edk2_riscv_fw=("$SHNG_EDK2_RISCV_CODE" "$SHNG_EDK2_RISCV_VARS")
        return 0
    fi
    # Fedora (edk2-riscv64), Arch (edk2-riscv), Debian and Ubuntu (qemu-efi-riscv64).
    for dir in /usr/share/edk2/riscv /usr/share/edk2/riscv64 /usr/share/qemu-efi-riscv64; do
        if [[ -f $dir/RISCV_VIRT_CODE.fd && -f $dir/RISCV_VIRT_VARS.fd ]]; then
            shng_edk2_riscv_fw=("$dir/RISCV_VIRT_CODE.fd" "$dir/RISCV_VIRT_VARS.fd")
            return 0
        fi
    done
    # The build QEMU itself ships, installed under its data directory.
    for dir in /usr/share/qemu /usr/local/share/qemu; do
        if [[ -f $dir/edk2-riscv-code.fd && -f $dir/edk2-riscv-vars.fd ]]; then
            shng_edk2_riscv_fw=("$dir/edk2-riscv-code.fd" "$dir/edk2-riscv-vars.fd")
            return 0
        fi
    done
    die "no EDK2 RISC-V firmware found in /usr/share/edk2/riscv, /usr/share/edk2/riscv64," \
        "/usr/share/qemu-efi-riscv64, /usr/share/qemu or /usr/local/share/qemu; install it" \
        "(edk2-riscv64 on Fedora, qemu-efi-riscv64 on Debian) or set SHNG_EDK2_RISCV_CODE" \
        "and SHNG_EDK2_RISCV_VARS"
}

shng_edk2_riscv_prepare() {
    local dir=$1
    [[ -f $dir/edk2-code.fd && -f $dir/edk2-vars-template.fd ]] && return 0
    shng_edk2_riscv_find
    log "using EDK2 firmware ${shng_edk2_riscv_fw[0]}"
    cp "${shng_edk2_riscv_fw[0]}" "$dir/edk2-code.fd.part"
    cp "${shng_edk2_riscv_fw[1]}" "$dir/edk2-vars-template.fd.part"
    truncate -s 32M "$dir/edk2-code.fd.part" "$dir/edk2-vars-template.fd.part"
    mv "$dir/edk2-code.fd.part" "$dir/edk2-code.fd"
    mv "$dir/edk2-vars-template.fd.part" "$dir/edk2-vars-template.fd"
}
