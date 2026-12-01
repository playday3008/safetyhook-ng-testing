#!/usr/bin/env python3
"""Assemble the mid-hook stubs and write src/arch/<arch>/stubs/mid_stubs.inc.

There is one output per architecture family: x86 (four stubs, one per ABI), arm64 (one AAPCS64
stub for Linux and Windows), rv64 (one LP64D stub for Linux and FreeBSD) and arm32 (one EABI
hard-float stub for Linux and FreeBSD). Each stub is
assembled with clang's integrated assembler, checked for relocations (a stub is copied to
arbitrary memory, so it must have none), and its .text is extracted as raw bytes. The patch
slots are found by scanning for marker bytes, each of which must occur exactly once. The CTX_*
layout constants declared in each .S are emitted alongside, so the tests can check them against
the C++ context types.

Usage: python3 -I tools/gen_stubs.py [--check]

--check regenerates every file in memory and exits with status 1 if any differs from the
committed one. Tools are taken from $CLANG and $LLVM_OBJCOPY, or clang and llvm-objcopy on
PATH.
"""

import argparse
import difflib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def repeated(byte: int, width: int) -> bytes:
    return bytes([byte]) * width


def x86_markers(width: int) -> list[tuple[str, bytes]]:
    """Pointer-sized absolute immediates."""
    return [(slot, repeated(byte, width)) for slot, byte in (("callback", 0x11), ("user", 0x22), ("resume", 0x33))]


# The 64-bit literals, then `udf #0x4444`, the word that becomes the direct `B resume`.
ARM64_MARKERS: list[tuple[str, bytes]] = [
    ("callback", repeated(0x11, 8)),
    ("user", repeated(0x22, 8)),
    ("resume", repeated(0x33, 8)),
    ("resume_b", struct.pack("<I", 0x00004444)),
]


# The 64-bit literals, then the 0x44444444 word that becomes the direct `JAL x0, resume`.
RV64_MARKERS: list[tuple[str, bytes]] = [
    ("callback", repeated(0x11, 8)),
    ("user", repeated(0x22, 8)),
    ("resume", repeated(0x33, 8)),
    ("resume_jal", repeated(0x44, 4)),
]


# The 32-bit literals, then the Thumb entry: `BX pc; NOP` (T16), code rather than a placeholder.
ARM32_MARKERS: list[tuple[str, bytes]] = [
    ("callback", repeated(0x11, 4)),
    ("user", repeated(0x22, 4)),
    ("resume", repeated(0x33, 4)),
    ("d32", repeated(0x44, 4)),
    ("thumb_entry", struct.pack("<HH", 0x4778, 0xBF00)),
]


@dataclass(frozen=True)
class StubSpec:
    name: str
    triple: str
    markers: list[tuple[str, bytes]]
    flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class StubSet:
    arch: str
    struct_doc: str
    specs: list[StubSpec]

    @property
    def stub_dir(self) -> Path:
        return ROOT / "src" / "arch" / self.arch / "stubs"

    @property
    def output(self) -> Path:
        return self.stub_dir / "mid_stubs.inc"


STUB_SETS: list[StubSet] = [
    StubSet(
        "x86",
        "A mid-hook stub blob and the offsets of its absolute-immediate patch slots.",
        [
            StubSpec("win64", "x86_64-pc-windows-msvc", x86_markers(8)),
            StubSpec("win32", "i686-pc-windows-msvc", x86_markers(4)),
            StubSpec("sysv64", "x86_64-linux-gnu", x86_markers(8)),
            StubSpec("sysv32", "i686-linux-gnu", x86_markers(4)),
        ],
    ),
    StubSet(
        "arm64",
        "A mid-hook stub blob, its 64-bit literal slots and the word that becomes `B resume`.",
        # Windows and Linux share the stub; the ELF triple only picks the object format.
        [StubSpec("aapcs64", "aarch64-linux-gnu", ARM64_MARKERS)],
    ),
    StubSet(
        "rv64",
        "A mid-hook stub blob, its 64-bit literal slots and the word that becomes `JAL x0, resume`.",
        # Linux and FreeBSD share the stub. RV64GC, so the stub may use compressed instructions.
        [StubSpec("lp64d", "riscv64-linux-gnu", RV64_MARKERS, ("-march=rv64gc",))],
    ),
    StubSet(
        "arm32",
        "A mid-hook stub blob, its 32-bit literal slots and the offset of its Thumb entry.",
        # Linux and FreeBSD share the stub. VFPv3 with 32 D registers, so the d16..d31 saves
        # assemble; the stub runs them only when the D32 word says the CPU has those registers.
        [StubSpec("eabihf", "armv7a-linux-gnueabihf", ARM32_MARKERS, ("-mfpu=vfpv3",))],
    ),
]

CTX_SET = re.compile(r"^\s*\.set\s+CTX_([A-Z0-9_]+)\s*,\s*(\d+)\s*$", re.MULTILINE)

BYTES_PER_LINE = 12


class GenError(Exception):
    pass


@dataclass
class Stub:
    name: str
    code: bytes
    slots: dict[str, int]
    layout: list[tuple[str, int]]


def find_tool(env_var: str, default: str) -> str:
    name = os.environ.get(env_var, default)
    path = shutil.which(name)
    if path is None:
        raise GenError(f"{name} not found (set ${env_var} or put it on PATH)")
    return path


def run(cmd: list[str]) -> None:
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise GenError(f"command failed: {' '.join(cmd)}\n{result.stdout}{result.stderr}")


def elf_relocation_sections(obj: bytes) -> list[str]:
    is64 = obj[4] == 2
    if is64:
        shoff: int = struct.unpack_from("<Q", obj, 0x28)[0]
        shentsize, shnum = struct.unpack_from("<HH", obj, 0x3A)
    else:
        shoff = struct.unpack_from("<I", obj, 0x20)[0]
        shentsize, shnum = struct.unpack_from("<HH", obj, 0x2E)
    found: list[str] = []
    for i in range(shnum):
        hdr = shoff + i * shentsize
        sh_type: int = struct.unpack_from("<I", obj, hdr + 4)[0]
        sh_size: int = (
            struct.unpack_from("<Q", obj, hdr + 0x20)[0]
            if is64
            else struct.unpack_from("<I", obj, hdr + 0x14)[0]
        )
        # SHT_RELA = 4, SHT_REL = 9
        if sh_type in (4, 9) and sh_size != 0:
            found.append(f"section {i} ({sh_size} bytes of relocations)")
    return found


def coff_relocation_sections(obj: bytes) -> list[str]:
    nsections: int = struct.unpack_from("<H", obj, 2)[0]
    opt_size: int = struct.unpack_from("<H", obj, 16)[0]
    found: list[str] = []
    for i in range(nsections):
        hdr = 20 + opt_size + i * 40
        name = obj[hdr : hdr + 8].rstrip(b"\0").decode("ascii", "replace")
        nrelocs: int = struct.unpack_from("<H", obj, hdr + 32)[0]
        if nrelocs != 0:
            found.append(f"{name} ({nrelocs} relocations)")
    return found


def relocation_sections(obj: bytes) -> list[str]:
    if obj[:4] == b"\x7fELF":
        return elf_relocation_sections(obj)
    machine: int = struct.unpack_from("<H", obj, 0)[0]
    if machine in (0x8664, 0x014C):
        return coff_relocation_sections(obj)
    raise GenError("unrecognised object format")


def find_slot(code: bytes, slot: str, marker: bytes, stub: str) -> int:
    width = len(marker)
    # Overlapping matches count, so a longer run of the marker byte is rejected as ambiguous.
    hits = [i for i in range(len(code) - width + 1) if code[i : i + width] == marker]
    if len(hits) != 1:
        raise GenError(f"{stub}: marker for slot_{slot} must occur exactly once, found {len(hits)}")
    return hits[0]


def build_stub(stub_dir: Path, spec: StubSpec, clang: str, objcopy: str, tmp: str) -> Stub:
    name, triple = spec.name, spec.triple
    source = stub_dir / f"mid_{name}.S"
    obj_path = Path(tmp) / f"mid_{name}.o"
    text_path = Path(tmp) / f"mid_{name}.bin"
    run([clang, "-c", f"--target={triple}", *spec.flags, "-x", "assembler", str(source), "-o", str(obj_path)])

    relocs = relocation_sections(obj_path.read_bytes())
    if relocs:
        raise GenError(f"{name}: stub must be position independent, object has relocations: {', '.join(relocs)}")

    # -O binary passes COFF objects through unchanged, so dump the section instead.
    run([objcopy, f"--dump-section=.text={text_path}", str(obj_path), os.devnull])
    code = text_path.read_bytes()
    if not code:
        raise GenError(f"{name}: empty .text")

    slots = {slot: find_slot(code, slot, marker, name) for slot, marker in spec.markers}

    layout = [(field.lower(), int(value)) for field, value in CTX_SET.findall(source.read_text())]
    if not layout:
        raise GenError(f"{name}: no CTX_* layout constants in {source.name}")
    return Stub(name, code, slots, layout)


def render(stub_set: StubSet, stubs: list[Stub]) -> str:
    arch = stub_set.arch
    slot_names = [slot for slot, _ in stub_set.specs[0].markers]
    out: list[str] = []
    out.append(f"// Generated by tools/gen_stubs.py from src/arch/{arch}/stubs/mid_*.S. Do not edit.")
    out.append("// Regenerate with `python3 -I tools/gen_stubs.py`.")
    out.append("#pragma once")
    out.append("")
    out.append("#include <cstddef>")
    out.append("#include <cstdint>")
    out.append("")
    out.append("#include <array>")
    out.append("#include <span>")
    out.append("")
    out.append(f"namespace shng::detail::{arch}::stubs {{")
    out.append(f"    /// {stub_set.struct_doc}")
    out.append("    // Only mid_engine.cpp includes this file, so the type never crosses a translation unit.")
    out.append("    // NOLINTNEXTLINE(misc-use-internal-linkage)")
    out.append("    struct stub {")
    out.append("        std::span<const std::uint8_t> bytes;")
    for slot in slot_names:
        out.append(f"        std::size_t                   slot_{slot};")
    out.append("    };")
    for stub in stubs:
        name, code, slots, layout = stub.name, stub.code, stub.slots, stub.layout
        out.append("")
        out.append(f"    inline constexpr std::array<std::uint8_t, {len(code)}> k_{name}_bytes{{")
        for i in range(0, len(code), BYTES_PER_LINE):
            chunk = ", ".join(f"0x{b:02x}" for b in code[i : i + BYTES_PER_LINE])
            out.append(f"        {chunk},")
        out.append("    };")
        inits = "".join(f", .slot_{slot} = {slots[slot]}" for slot in slot_names)
        out.append(f"    inline constexpr stub k_{name}{{.bytes = k_{name}_bytes{inits}}};")
        out.append("")
        out.append(f"    /// Context field offsets the {name} stub builds its frame with.")
        out.append(f"    namespace {name}_frame {{")
        width = max(len(field) for field, _ in layout)
        for field, value in layout:
            out.append(f"        inline constexpr std::size_t {field.ljust(width)} = {value};")
        out.append(f"    }} // namespace {name}_frame")
    out.append(f"}} // namespace shng::detail::{arch}::stubs")
    out.append("")
    return "\n".join(out)


def generate() -> list[tuple[Path, str]]:
    clang = find_tool("CLANG", "clang")
    objcopy = find_tool("LLVM_OBJCOPY", "llvm-objcopy")
    outputs: list[tuple[Path, str]] = []
    with tempfile.TemporaryDirectory() as tmp:
        for stub_set in STUB_SETS:
            stubs = [build_stub(stub_set.stub_dir, spec, clang, objcopy, tmp) for spec in stub_set.specs]
            outputs.append((stub_set.output, render(stub_set, stubs)))
    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate src/arch/<arch>/stubs/mid_stubs.inc.")
    parser.add_argument("--check", action="store_true", help="diff against the committed files instead of writing them")
    check: bool = parser.parse_args().check

    try:
        outputs = generate()
    except GenError as e:
        print(f"gen_stubs: {e}", file=sys.stderr)
        return 2

    status = 0
    for output, text in outputs:
        rel = output.relative_to(ROOT).as_posix()
        if check:
            current = output.read_text() if output.exists() else ""
            if current == text:
                print(f"{rel} is up to date")
                continue
            sys.stdout.writelines(
                difflib.unified_diff(current.splitlines(True), text.splitlines(True), f"a/{rel}", f"b/{rel}")
            )
            print(f"{rel} is stale; run python3 -I tools/gen_stubs.py", file=sys.stderr)
            status = 1
            continue
        output.write_text(text, newline="\n")
        print(f"wrote {rel}")
    return status


if __name__ == "__main__":
    sys.exit(main())
