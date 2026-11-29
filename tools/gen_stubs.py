#!/usr/bin/env python3
"""Assemble the x86 mid-hook stubs and write src/arch/x86/stubs/mid_stubs.inc.

Each stub is assembled with clang's integrated assembler, checked for relocations (a stub is
copied to arbitrary memory, so it must have none), and its .text is extracted as raw bytes.
The patch slots are found by scanning for the marker immediates, each of which must occur
exactly once. The CTX_* layout constants declared in each .S are emitted alongside, so the
tests can check them against the C++ context types.

Usage: python3 -I tools/gen_stubs.py [--check]

--check regenerates the file in memory and exits with status 1 if it differs from the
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
STUB_DIR = ROOT / "src" / "arch" / "x86" / "stubs"
OUTPUT = STUB_DIR / "mid_stubs.inc"

# (name, target triple, slot width in bytes)
STUBS: list[tuple[str, str, int]] = [
    ("win64", "x86_64-pc-windows-msvc", 8),
    ("win32", "i686-pc-windows-msvc", 4),
    ("sysv64", "x86_64-linux-gnu", 8),
    ("sysv32", "i686-linux-gnu", 4),
]

# slot name -> repeated marker byte
MARKERS: list[tuple[str, int]] = [("callback", 0x11), ("user", 0x22), ("resume", 0x33)]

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


def find_slot(code: bytes, slot: str, byte: int, width: int, stub: str) -> int:
    marker = bytes([byte]) * width
    # Overlapping matches count, so a longer run of the marker byte is rejected as ambiguous.
    hits = [i for i in range(len(code) - width + 1) if code[i : i + width] == marker]
    if len(hits) != 1:
        raise GenError(f"{stub}: marker for slot_{slot} must occur exactly once, found {len(hits)}")
    return hits[0]


def build_stub(name: str, triple: str, width: int, clang: str, objcopy: str, tmp: str) -> Stub:
    source = STUB_DIR / f"mid_{name}.S"
    obj_path = Path(tmp) / f"mid_{name}.o"
    text_path = Path(tmp) / f"mid_{name}.bin"
    run([clang, "-c", f"--target={triple}", "-x", "assembler", str(source), "-o", str(obj_path)])

    relocs = relocation_sections(obj_path.read_bytes())
    if relocs:
        raise GenError(f"{name}: stub must be position independent, object has relocations: {', '.join(relocs)}")

    # -O binary passes COFF objects through unchanged, so dump the section instead.
    run([objcopy, f"--dump-section=.text={text_path}", str(obj_path), os.devnull])
    code = text_path.read_bytes()
    if not code:
        raise GenError(f"{name}: empty .text")

    slots = {slot: find_slot(code, slot, byte, width, name) for slot, byte in MARKERS}

    layout = [(field.lower(), int(value)) for field, value in CTX_SET.findall(source.read_text())]
    if not layout:
        raise GenError(f"{name}: no CTX_* layout constants in {source.name}")
    return Stub(name, code, slots, layout)


def render(stubs: list[Stub]) -> str:
    out: list[str] = []
    out.append("// Generated by tools/gen_stubs.py from src/arch/x86/stubs/mid_*.S. Do not edit.")
    out.append("// Regenerate with `python3 -I tools/gen_stubs.py`.")
    out.append("#pragma once")
    out.append("")
    out.append("#include <cstddef>")
    out.append("#include <cstdint>")
    out.append("")
    out.append("#include <array>")
    out.append("#include <span>")
    out.append("")
    out.append("namespace shng::detail::x86::stubs {")
    out.append("    /// A mid-hook stub blob and the offsets of its absolute-immediate patch slots.")
    out.append("    // Only mid_engine.cpp includes this file, so the type never crosses a translation unit.")
    out.append("    // NOLINTNEXTLINE(misc-use-internal-linkage)")
    out.append("    struct stub {")
    out.append("        std::span<const std::uint8_t> bytes;")
    out.append("        std::size_t                   slot_callback;")
    out.append("        std::size_t                   slot_user;")
    out.append("        std::size_t                   slot_resume;")
    out.append("    };")
    for stub in stubs:
        name, code, slots, layout = stub.name, stub.code, stub.slots, stub.layout
        out.append("")
        out.append(f"    inline constexpr std::array<std::uint8_t, {len(code)}> k_{name}_bytes{{")
        for i in range(0, len(code), BYTES_PER_LINE):
            chunk = ", ".join(f"0x{b:02x}" for b in code[i : i + BYTES_PER_LINE])
            out.append(f"        {chunk},")
        out.append("    };")
        out.append(
            f"    inline constexpr stub k_{name}{{.bytes = k_{name}_bytes, "
            f".slot_callback = {slots['callback']}, .slot_user = {slots['user']}, "
            f".slot_resume = {slots['resume']}}};"
        )
        out.append("")
        out.append(f"    /// Context field offsets the {name} stub builds its frame with.")
        out.append(f"    namespace {name}_frame {{")
        width = max(len(field) for field, _ in layout)
        for field, value in layout:
            out.append(f"        inline constexpr std::size_t {field.ljust(width)} = {value};")
        out.append(f"    }} // namespace {name}_frame")
    out.append("} // namespace shng::detail::x86::stubs")
    out.append("")
    return "\n".join(out)


def generate() -> str:
    clang = find_tool("CLANG", "clang")
    objcopy = find_tool("LLVM_OBJCOPY", "llvm-objcopy")
    with tempfile.TemporaryDirectory() as tmp:
        stubs = [build_stub(name, triple, width, clang, objcopy, tmp) for name, triple, width in STUBS]
    return render(stubs)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate src/arch/x86/stubs/mid_stubs.inc.")
    parser.add_argument("--check", action="store_true", help="diff against the committed file instead of writing it")
    check: bool = parser.parse_args().check

    try:
        text = generate()
    except GenError as e:
        print(f"gen_stubs: {e}", file=sys.stderr)
        return 2

    rel = OUTPUT.relative_to(ROOT).as_posix()
    if check:
        current = OUTPUT.read_text() if OUTPUT.exists() else ""
        if current == text:
            print(f"{rel} is up to date")
            return 0
        sys.stdout.writelines(
            difflib.unified_diff(current.splitlines(True), text.splitlines(True), f"a/{rel}", f"b/{rel}")
        )
        print(f"{rel} is stale; run python3 -I tools/gen_stubs.py", file=sys.stderr)
        return 1

    OUTPUT.write_text(text, newline="\n")
    print(f"wrote {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
