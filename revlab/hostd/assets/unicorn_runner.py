#!/usr/bin/env python3
"""Offline multi-architecture loader-grade Unicorn function emulator & verifier.

Supports arm64, arm, thumb, x86_64 (SysV & Win64 ABI), x86, mips, and mipsel.
Maps real ELF / PE loadable segments at their virtual addresses (with raw
shellcode fallback), allocates non-overlapping stack, virtual heap, mini-libc
stub page (memcpy/memset/strlen/strcmp/malloc/free), and return sentinel page,
and attaches UC_HOOK_MEM_UNMAPPED diagnostics with optional Capstone disasm.
"""

from __future__ import annotations

import argparse
import io
import json
import struct
import sys
from pathlib import Path
from typing import Any


PAGE_SIZE = 0x1000
LIBC_NAMES = ("memcpy", "memset", "strlen", "strcmp", "malloc", "free")


def align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def align_down(value: int, alignment: int) -> int:
    return (value // alignment) * alignment


def _normalize_arch(raw: str) -> str:
    val = (raw or "arm64").strip().lower()
    aliases = {
        "aarch64": "arm64",
        "arm64-v8a": "arm64",
        "arm64e": "arm64",
        "armeabi": "arm",
        "armeabi-v7a": "arm",
        "armv7": "arm",
        "arm32": "arm",
        "thumb": "thumb",
        "thumb2": "thumb",
        "thumbv7": "thumb",
        "arm-thumb": "thumb",
        "amd64": "x86_64",
        "x64": "x86_64",
        "i386": "x86",
        "i686": "x86",
        "x86_32": "x86",
        "mips": "mips",
        "mipsbe": "mips",
        "mips32": "mips",
        "mips32be": "mips",
        "mipsel": "mipsel",
        "mipsle": "mipsel",
        "mips32el": "mipsel",
        "mips32le": "mipsel",
    }
    return aliases.get(val, val)


def _normalize_abi(raw: str | None, norm_arch: str, code_bytes: bytes) -> str:
    val = (raw or "auto").strip().lower()
    if val in ("win64", "windows", "ms", "msvc"):
        return "win64"
    if val in ("sysv", "unix", "linux", "darwin", "posix"):
        return "sysv"
    if norm_arch == "x86_64" and len(code_bytes) >= 2 and code_bytes[:2] == b"MZ":
        return "win64"
    return "sysv"


def _parse_int(val: Any) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val.strip(), 0)
    raise ValueError(f"cannot parse integer from {val!r}")


def _arch_spec(arch: str, abi: str = "sysv") -> dict[str, Any]:
    from unicorn import (
        UC_ARCH_ARM,
        UC_ARCH_ARM64,
        UC_ARCH_MIPS,
        UC_ARCH_X86,
        UC_MODE_32,
        UC_MODE_64,
        UC_MODE_ARM,
        UC_MODE_BIG_ENDIAN,
        UC_MODE_LITTLE_ENDIAN,
        UC_MODE_MIPS32,
        UC_MODE_THUMB,
    )
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_PC,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X4,
        UC_ARM64_REG_X5,
        UC_ARM64_REG_X6,
        UC_ARM64_REG_X7,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_R4,
        UC_ARM_REG_R5,
        UC_ARM_REG_SP,
    )
    from unicorn.mips_const import (
        UC_MIPS_REG_A0,
        UC_MIPS_REG_A1,
        UC_MIPS_REG_A2,
        UC_MIPS_REG_A3,
        UC_MIPS_REG_FP,
        UC_MIPS_REG_GP,
        UC_MIPS_REG_PC,
        UC_MIPS_REG_RA,
        UC_MIPS_REG_SP,
        UC_MIPS_REG_T0,
        UC_MIPS_REG_T1,
        UC_MIPS_REG_V0,
        UC_MIPS_REG_V1,
    )
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_EBX,
        UC_X86_REG_ECX,
        UC_X86_REG_EDI,
        UC_X86_REG_EDX,
        UC_X86_REG_EIP,
        UC_X86_REG_ESI,
        UC_X86_REG_ESP,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_RAX,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )

    if arch == "arm64":
        return {
            "uc_arch": UC_ARCH_ARM64,
            "uc_mode": UC_MODE_ARM,
            "pc_lsb": 0,
            "endian": "<",
            "sp": UC_ARM64_REG_SP,
            "pc": UC_ARM64_REG_PC,
            "lr": UC_ARM64_REG_LR,
            "ret_reg": ("x0", UC_ARM64_REG_X0),
            "ret_insn": bytes.fromhex("c0035fd6"),  # ret
            "ptr_size": 8,
            "shadow_space": 0,
            "abi": "aapcs64",
            "regs": {
                "x0": UC_ARM64_REG_X0,
                "x1": UC_ARM64_REG_X1,
                "x2": UC_ARM64_REG_X2,
                "x3": UC_ARM64_REG_X3,
                "x4": UC_ARM64_REG_X4,
                "x5": UC_ARM64_REG_X5,
                "x6": UC_ARM64_REG_X6,
                "x7": UC_ARM64_REG_X7,
            },
            "out_regs": ["x0", "x1", "x2", "x3"],
            "arg_order": ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        }
    if arch in ("arm", "thumb"):
        is_thumb = arch == "thumb"
        return {
            "uc_arch": UC_ARCH_ARM,
            "uc_mode": UC_MODE_THUMB if is_thumb else UC_MODE_ARM,
            "pc_lsb": 1 if is_thumb else 0,
            "endian": "<",
            "sp": UC_ARM_REG_SP,
            "pc": UC_ARM_REG_PC,
            "lr": UC_ARM_REG_LR,
            "ret_reg": ("r0", UC_ARM_REG_R0),
            "ret_insn": bytes.fromhex("7047") if is_thumb else bytes.fromhex("1eff2fe1"),  # bx lr
            "ptr_size": 4,
            "shadow_space": 0,
            "abi": "aapcs",
            "regs": {
                "r0": UC_ARM_REG_R0,
                "r1": UC_ARM_REG_R1,
                "r2": UC_ARM_REG_R2,
                "r3": UC_ARM_REG_R3,
                "r4": UC_ARM_REG_R4,
                "r5": UC_ARM_REG_R5,
            },
            "out_regs": ["r0", "r1", "r2", "r3"],
            "arg_order": ["r0", "r1", "r2", "r3"],
        }
    if arch == "x86_64":
        is_win64 = abi == "win64"
        return {
            "uc_arch": UC_ARCH_X86,
            "uc_mode": UC_MODE_64,
            "pc_lsb": 0,
            "endian": "<",
            "sp": UC_X86_REG_RSP,
            "pc": UC_X86_REG_RIP,
            "lr": None,
            "ret_reg": ("rax", UC_X86_REG_RAX),
            "ret_insn": b"\xc3",  # ret
            "ptr_size": 8,
            "shadow_space": 32 if is_win64 else 0,
            "abi": "win64" if is_win64 else "sysv",
            "regs": {
                "rax": UC_X86_REG_RAX,
                "rbx": UC_X86_REG_RBX,
                "rdi": UC_X86_REG_RDI,
                "rsi": UC_X86_REG_RSI,
                "rdx": UC_X86_REG_RDX,
                "rcx": UC_X86_REG_RCX,
                "r8": UC_X86_REG_R8,
                "r9": UC_X86_REG_R9,
            },
            "out_regs": ["rax", "rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            "arg_order": ["rcx", "rdx", "r8", "r9"] if is_win64 else ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        }
    if arch == "x86":
        return {
            "uc_arch": UC_ARCH_X86,
            "uc_mode": UC_MODE_32,
            "pc_lsb": 0,
            "endian": "<",
            "sp": UC_X86_REG_ESP,
            "pc": UC_X86_REG_EIP,
            "lr": None,
            "ret_reg": ("eax", UC_X86_REG_EAX),
            "ret_insn": b"\xc3",  # ret
            "ptr_size": 4,
            "shadow_space": 0,
            "abi": "cdecl",
            "regs": {
                "eax": UC_X86_REG_EAX,
                "ebx": UC_X86_REG_EBX,
                "ecx": UC_X86_REG_ECX,
                "edx": UC_X86_REG_EDX,
                "esi": UC_X86_REG_ESI,
                "edi": UC_X86_REG_EDI,
            },
            "out_regs": ["eax", "ebx", "ecx", "edx"],
            "arg_order": ["ecx", "edx"],
        }
    if arch in ("mips", "mipsel"):
        is_le = arch == "mipsel"
        return {
            "uc_arch": UC_ARCH_MIPS,
            "uc_mode": UC_MODE_MIPS32 | (UC_MODE_LITTLE_ENDIAN if is_le else UC_MODE_BIG_ENDIAN),
            "pc_lsb": 0,
            "endian": "<" if is_le else ">",
            "sp": UC_MIPS_REG_SP,
            "pc": UC_MIPS_REG_PC,
            "lr": UC_MIPS_REG_RA,
            "ret_reg": ("v0", UC_MIPS_REG_V0),
            "ret_insn": bytes.fromhex("0800e00300000000") if is_le else bytes.fromhex("03e0000800000000"),  # jr $ra; nop
            "ptr_size": 4,
            "shadow_space": 16,
            "abi": "o32",
            "regs": {
                "v0": UC_MIPS_REG_V0,
                "v1": UC_MIPS_REG_V1,
                "a0": UC_MIPS_REG_A0,
                "a1": UC_MIPS_REG_A1,
                "a2": UC_MIPS_REG_A2,
                "a3": UC_MIPS_REG_A3,
                "t0": UC_MIPS_REG_T0,
                "t1": UC_MIPS_REG_T1,
                "gp": UC_MIPS_REG_GP,
                "fp": UC_MIPS_REG_FP,
            },
            "out_regs": ["v0", "v1", "a0", "a1", "a2", "a3"],
            "arg_order": ["a0", "a1", "a2", "a3"],
        }
    raise ValueError(
        f"unsupported architecture {arch!r} (want arm64, arm, thumb, x86_64, x86, mips, mipsel)"
    )


def _merge_page_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    aligned = sorted(
        (align_down(start, PAGE_SIZE), align_up(max(end, start + 1), PAGE_SIZE))
        for start, end in ranges
    )
    merged: list[tuple[int, int]] = [aligned[0]]
    for start, end in aligned[1:]:
        prev_s, prev_e = merged[-1]
        if start <= prev_e:
            merged[-1] = (prev_s, max(prev_e, end))
        else:
            merged.append((start, end))
    return merged


def _load_elf_image(code_bytes: bytes) -> dict[str, Any] | None:
    if len(code_bytes) < 52 or code_bytes[:4] != b"\x7fELF":
        return None
    ei_class = code_bytes[4]
    ei_data = code_bytes[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"

    segments: list[dict[str, Any]] = []
    got_symbols: dict[str, int] = {}
    e_type = 0
    e_entry = 0

    # Try pyelftools first for full PT_LOAD + relocation/GOT symbol resolution
    parsed_with_elftools = False
    try:
        from elftools.elf.elffile import ELFFile  # type: ignore

        elf = ELFFile(io.BytesIO(code_bytes))
        e_type_val = elf.header["e_type"]
        e_type = 3 if e_type_val == "ET_DYN" else (2 if e_type_val == "ET_EXEC" else 0)
        e_entry = int(elf.header["e_entry"])
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            p_vaddr = int(seg["p_vaddr"])
            p_memsz = int(seg["p_memsz"])
            p_filesz = int(seg["p_filesz"])
            p_offset = int(seg["p_offset"])
            p_flags = int(seg["p_flags"])
            if p_memsz <= 0:
                continue
            seg_data = code_bytes[p_offset : p_offset + min(p_filesz, p_memsz)]
            segments.append(
                {
                    "vaddr": p_vaddr,
                    "memsz": p_memsz,
                    "filesz": len(seg_data),
                    "file_offset": p_offset,
                    "flags": p_flags,
                    "data": seg_data,
                }
            )
        # Collect GOT/PLT relocation entries for built-in mini-libc stubs
        try:
            for sec in elf.iter_sections():
                if not hasattr(sec, "iter_relocations"):
                    continue
                symtab_idx = sec["sh_link"]
                symtab = elf.get_section(symtab_idx) if symtab_idx else None
                if symtab is None or not hasattr(symtab, "get_symbol"):
                    continue
                for rel in sec.iter_relocations():
                    sym_idx = rel["r_info_sym"]
                    if sym_idx <= 0:
                        continue
                    sym_name = symtab.get_symbol(sym_idx).name
                    if sym_name in LIBC_NAMES:
                        got_symbols[sym_name] = int(rel["r_offset"])
        except Exception:
            pass
        parsed_with_elftools = True
    except Exception:
        parsed_with_elftools = False

    if not parsed_with_elftools:
        # Pure-Python ELF32 / ELF64 program header fallback
        if is_64 and len(code_bytes) >= 64:
            e_type, _mach, _ver, e_entry, e_phoff, _shoff, _fl, _ehs, e_phentsize, e_phnum = struct.unpack_from(
                endian + "HHIQQQIHHH", code_bytes, 16
            )
        elif not is_64 and len(code_bytes) >= 52:
            e_type, _mach, _ver, e_entry, e_phoff, _shoff, _fl, _ehs, e_phentsize, e_phnum = struct.unpack_from(
                endian + "HHIIIIIHHH", code_bytes, 16
            )
        else:
            return None

        if e_phoff and e_phentsize and e_phnum:
            for i in range(min(e_phnum, 64)):
                off = e_phoff + i * e_phentsize
                if is_64:
                    if off + 56 > len(code_bytes):
                        break
                    p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz = struct.unpack_from(
                        endian + "IIQQQQQ", code_bytes, off
                    )
                else:
                    if off + 32 > len(code_bytes):
                        break
                    p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags = struct.unpack_from(
                        endian + "IIIIIII", code_bytes, off
                    )
                if p_type != 1 or p_memsz <= 0:  # PT_LOAD == 1
                    continue
                seg_data = code_bytes[p_offset : p_offset + min(p_filesz, p_memsz)]
                segments.append(
                    {
                        "vaddr": p_vaddr,
                        "memsz": p_memsz,
                        "filesz": len(seg_data),
                        "file_offset": p_offset,
                        "flags": p_flags,
                        "data": seg_data,
                    }
                )

    if not segments:
        return None

    min_vaddr = min(s["vaddr"] for s in segments)
    load_bias = 0x00400000 if (e_type == 3 or min_vaddr < 0x10000) else 0
    for seg in segments:
        seg["mapped_vaddr"] = seg["vaddr"] + load_bias
    mapped_got = {name: (off + load_bias) for name, off in got_symbols.items()}
    return {
        "format": "ELF",
        "bits": 64 if is_64 else 32,
        "load_bias": load_bias,
        "entry_va": (e_entry + load_bias) if e_entry else segments[0]["mapped_vaddr"],
        "segments": segments,
        "got_symbols": mapped_got,
    }


def _load_pe_image(code_bytes: bytes) -> dict[str, Any] | None:
    if len(code_bytes) < 64 or code_bytes[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", code_bytes, 0x3C)[0]
    if pe_off + 24 > len(code_bytes) or code_bytes[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None

    _machine, num_sections, _ts, _sym, _nsym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", code_bytes, pe_off + 4
    )
    opt_off = pe_off + 24
    if opt_off + 24 > len(code_bytes):
        return None
    pe_magic = struct.unpack_from("<H", code_bytes, opt_off)[0]
    if pe_magic == 0x20B and opt_off + 64 <= len(code_bytes):  # PE32+
        is_64 = True
        entry_rva = struct.unpack_from("<I", code_bytes, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", code_bytes, opt_off + 24)[0]
        size_of_headers = struct.unpack_from("<I", code_bytes, opt_off + 60)[0]
    elif pe_magic == 0x10B and opt_off + 64 <= len(code_bytes):  # PE32
        is_64 = False
        entry_rva = struct.unpack_from("<I", code_bytes, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", code_bytes, opt_off + 28)[0]
        size_of_headers = struct.unpack_from("<I", code_bytes, opt_off + 60)[0]
    else:
        return None

    if image_base == 0 or image_base > 0x00007FFFF0000000:
        image_base = 0x140000000 if is_64 else 0x00400000

    segments: list[dict[str, Any]] = []
    hdr_sz = min(max(size_of_headers, 0x200), len(code_bytes))
    segments.append(
        {
            "name": "PE_HEADERS",
            "vaddr": 0,
            "mapped_vaddr": image_base,
            "memsz": max(hdr_sz, PAGE_SIZE),
            "filesz": hdr_sz,
            "file_offset": 0,
            "flags": 4,
            "data": code_bytes[:hdr_sz],
        }
    )

    sec_table_off = opt_off + opt_size
    for i in range(min(num_sections, 96)):
        off = sec_table_off + i * 40
        if off + 40 > len(code_bytes):
            break
        raw_name = code_bytes[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr, _, _, _, _, sec_chars = struct.unpack_from(
            "<IIIIIIHHI", code_bytes, off + 8
        )
        memsz = max(vsize, raw_size)
        if memsz <= 0:
            continue
        sec_data = code_bytes[raw_ptr : raw_ptr + raw_size] if raw_ptr < len(code_bytes) else b""
        segments.append(
            {
                "name": raw_name,
                "vaddr": vaddr,
                "mapped_vaddr": image_base + vaddr,
                "memsz": memsz,
                "filesz": len(sec_data),
                "file_offset": raw_ptr,
                "flags": sec_chars,
                "data": sec_data,
            }
        )

    if len(segments) <= 1:
        return None

    return {
        "format": "PE",
        "bits": 64 if is_64 else 32,
        "load_bias": image_base,
        "entry_va": image_base + entry_rva if entry_rva else segments[1]["mapped_vaddr"],
        "segments": segments,
        "got_symbols": {},
    }


def _resolve_loaded_addr(addr_spec: int, loaded: dict[str, Any], allow_zero_entry: bool) -> int:
    if addr_spec == 0 and allow_zero_entry:
        return int(loaded["entry_va"])
    segments = loaded["segments"]
    bias = int(loaded["load_bias"])
    # 1. Exact virtual address inside a mapped segment
    for seg in segments:
        s = seg["mapped_vaddr"]
        if s <= addr_spec < s + seg["memsz"]:
            return addr_spec
    # 2. RVA / PIE relative offset + load_bias
    cand = bias + addr_spec
    for seg in segments:
        s = seg["mapped_vaddr"]
        if s <= cand < s + seg["memsz"]:
            return cand
    # 3. File offset translated into mapped virtual address
    for seg in segments:
        fo = seg["file_offset"]
        fsz = seg["filesz"]
        if fsz > 0 and fo <= addr_spec < fo + fsz:
            return seg["mapped_vaddr"] + (addr_spec - fo)
    raise ValueError(f"address/offset 0x{addr_spec:x} does not fall within any loaded {loaded['format']} segment")


def _disasm_at_pc(arch: str, code_bytes: bytes, pc: int) -> str | None:
    if not code_bytes:
        return None
    try:
        import capstone as cs  # type: ignore
    except Exception:
        return None
    cs_map = {
        "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
        "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
        "thumb": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB),
        "x86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64),
        "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
        "mips": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_BIG_ENDIAN),
        "mipsel": (cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 | cs.CS_MODE_LITTLE_ENDIAN),
    }
    if arch not in cs_map:
        return None
    try:
        md = cs.Cs(*cs_map[arch])
        for insn in md.disasm(code_bytes, pc & ~1 if arch == "thumb" else pc, count=1):
            return f"{insn.mnemonic} {insn.op_str}".strip()
    except Exception:
        return None
    return None


def _read_c_string(mu: Any, addr: int, max_len: int = 65536) -> bytes:
    out = bytearray()
    chunk_sz = 64
    cur = addr
    while len(out) < max_len:
        try:
            chunk = bytes(mu.mem_read(cur, min(chunk_sz, max_len - len(out))))
        except Exception:
            break
        nul = chunk.find(b"\x00")
        if nul != -1:
            out.extend(chunk[:nul])
            break
        out.extend(chunk)
        cur += len(chunk)
    return bytes(out)


def emulate_snippet(
    code_bytes: bytes,
    arch: str = "arm64",
    entry_offset: int = 0,
    stop_offset: int = 0,
    regs_in: dict[str, Any] | None = None,
    max_instructions: int = 10000,
    timeout_ms: int = 2000,
    abi: str | None = None,
    libc_stubs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from unicorn import (
        UC_HOOK_CODE,
        UC_HOOK_MEM_UNMAPPED,
        UC_MEM_FETCH_UNMAPPED,
        UC_MEM_READ_UNMAPPED,
        UC_MEM_WRITE_UNMAPPED,
        Uc,
        UcError,
    )

    if not code_bytes:
        raise ValueError("code buffer is empty")

    norm_arch = _normalize_arch(arch)
    effective_abi = _normalize_abi(abi, norm_arch, code_bytes)
    spec = _arch_spec(norm_arch, effective_abi)
    ptr_size = spec["ptr_size"]
    ptr_fmt = spec["endian"] + ("Q" if ptr_size == 8 else "I")

    # 1. Load image: real ELF/PE segments at VAs, or raw shellcode flat mapping
    loaded = _load_elf_image(code_bytes) or _load_pe_image(code_bytes)
    mu = Uc(spec["uc_arch"], spec["uc_mode"])

    mapped_segments_info: list[dict[str, Any]] = []
    mapped_ranges: list[tuple[int, int]] = []
    got_symbols: dict[str, int] = {}

    if loaded is not None:
        loader_format = loaded["format"]
        got_symbols = dict(loaded.get("got_symbols") or {})
        raw_ranges = [
            (seg["mapped_vaddr"], seg["mapped_vaddr"] + seg["memsz"])
            for seg in loaded["segments"]
        ]
        mapped_ranges = _merge_page_ranges(raw_ranges)
        for m_start, m_end in mapped_ranges:
            mu.mem_map(m_start, m_end - m_start)
        for seg in loaded["segments"]:
            if seg["data"]:
                mu.mem_write(seg["mapped_vaddr"], seg["data"])
            mapped_segments_info.append(
                {
                    "name": seg.get("name", "PT_LOAD"),
                    "vaddr": hex(seg["mapped_vaddr"]),
                    "memsz": seg["memsz"],
                    "filesz": seg["filesz"],
                }
            )
        code_base = mapped_ranges[0][0]
        highest_code_end = max(end for _, end in mapped_ranges)
        code_size = sum(end - start for start, end in mapped_ranges)
        start_addr = _resolve_loaded_addr(entry_offset, loaded, allow_zero_entry=True)
        end_addr = _resolve_loaded_addr(stop_offset, loaded, allow_zero_entry=False) if stop_offset > 0 else 0
    else:
        loader_format = "RAW"
        if entry_offset < 0 or entry_offset >= len(code_bytes):
            raise ValueError(
                f"entry_offset 0x{entry_offset:x} out of range (size=0x{len(code_bytes):x})"
            )
        code_base = 0x00400000
        code_size = max(0x10000, align_up(len(code_bytes), PAGE_SIZE))
        mu.mem_map(code_base, code_size)
        mu.mem_write(code_base, code_bytes)
        highest_code_end = code_base + code_size
        mapped_ranges = [(code_base, highest_code_end)]
        start_addr = code_base + entry_offset
        end_addr = (code_base + stop_offset) if stop_offset > 0 else 0

    # 2. Allocate non-overlapping stack, virtual heap, mini-libc stub page, and return sentinel
    stack_base = align_up(highest_code_end + 0x10000, 0x10000)
    stack_size = 0x00100000  # 1 MiB
    heap_base = align_up(stack_base + stack_size + 0x10000, 0x10000)
    heap_size = 0x00200000  # 2 MiB
    stub_base = align_up(heap_base + heap_size + 0x10000, 0x10000)
    stub_size = 0x00010000  # 64 KiB
    sentinel_base = align_up(stub_base + stub_size + 0x10000, 0x10000)
    sentinel_size = PAGE_SIZE
    ret_sentinel = sentinel_base

    mu.mem_map(stack_base, stack_size)
    mu.mem_map(heap_base, heap_size)
    mu.mem_map(stub_base, stub_size)
    mu.mem_map(sentinel_base, sentinel_size)

    if end_addr == 0:
        end_addr = ret_sentinel

    # 3. Populate mini-libc stub page with native return instructions + GOT patching
    ret_insn = spec["ret_insn"]
    mu.mem_write(stub_base, ret_insn)  # trampoline at stub_base + 0x0
    builtin_stub_addrs: dict[str, int] = {}
    stub_dispatch: dict[int, str] = {}
    for idx, fn_name in enumerate(LIBC_NAMES):
        slot_addr = stub_base + 0x10 * (idx + 1)
        mu.mem_write(slot_addr, ret_insn)
        builtin_stub_addrs[fn_name] = slot_addr | spec["pc_lsb"]
        stub_dispatch[slot_addr] = fn_name

    # Auto-patch ELF GOT slots for known libc imports to point to stub slots
    for fn_name, got_va in got_symbols.items():
        if fn_name in builtin_stub_addrs:
            try:
                mu.mem_write(got_va, struct.pack(ptr_fmt, builtin_stub_addrs[fn_name]))
            except Exception:
                pass

    # Register caller-supplied libc stub hook addresses (supports {name: addr} or {addr: name})
    if isinstance(libc_stubs, dict):
        for k, v in libc_stubs.items():
            k_str = str(k).strip().lower()
            v_str = str(v).strip().lower()
            if k_str in LIBC_NAMES:
                addr_val = _parse_int(v)
                stub_dispatch[addr_val & ~1 if norm_arch == "thumb" else addr_val] = k_str
            elif v_str in LIBC_NAMES:
                addr_val = _parse_int(k)
                stub_dispatch[addr_val & ~1 if norm_arch == "thumb" else addr_val] = v_str

    # 4. Initialize stack, ABI shadow space, return address, and input arguments
    inputs = regs_in or {}
    reg_map = spec["regs"]
    arg_order = spec["arg_order"]
    numbered_args: dict[int, int] = {}
    for name, val in inputs.items():
        key = str(name).strip().lower()
        if key.startswith("arg") and key[3:].isdigit():
            numbered_args[int(key[3:])] = _parse_int(val)

    sp_top = stack_base + stack_size - 0x1000  # 16-byte aligned
    max_arg_idx = max(numbered_args.keys(), default=-1)
    shadow_space = int(spec.get("shadow_space", 0))

    if spec["lr"] is not None:
        # ARM64 / ARM / Thumb / MIPS
        spill_count = max(0, max_arg_idx + 1 - len(arg_order))
        reserve = align_up(shadow_space + spill_count * ptr_size, 16)
        sp_addr = sp_top - reserve
        mu.reg_write(spec["sp"], sp_addr)
        mu.reg_write(spec["lr"], ret_sentinel | spec["pc_lsb"])
        for idx, val in numbered_args.items():
            if idx < len(arg_order):
                mu.reg_write(reg_map[arg_order[idx]], val)
            else:
                slot = sp_addr + shadow_space + (idx - len(arg_order)) * ptr_size
                mu.mem_write(slot, struct.pack(ptr_fmt, val & ((1 << (ptr_size * 8)) - 1)))
    else:
        # x86_64 (SysV or Win64) and x86 (cdecl)
        if norm_arch == "x86_64":
            spill_count = max(0, max_arg_idx + 1 - len(arg_order))
            # Keep (sp_addr + 8) 16-byte aligned on function entry!
            reserve = align_up(shadow_space + spill_count * ptr_size, 16)
            frame_base = sp_top - reserve
            sp_addr = frame_base - ptr_size
            mu.mem_write(sp_addr, struct.pack(ptr_fmt, ret_sentinel))
            mu.reg_write(spec["sp"], sp_addr)
            for idx, val in numbered_args.items():
                if idx < len(arg_order):
                    mu.reg_write(reg_map[arg_order[idx]], val)
                else:
                    slot = sp_addr + ptr_size + shadow_space + (idx - len(arg_order)) * ptr_size
                    mu.mem_write(slot, struct.pack(ptr_fmt, val & 0xFFFFFFFFFFFFFFFF))
        else:
            # x86 cdecl: return addr at [esp], arg0 at [esp+4], arg1 at [esp+8]...
            spill_count = max(0, max_arg_idx + 1)
            reserve = align_up(spill_count * ptr_size, 16)
            sp_addr = sp_top - reserve - ptr_size
            mu.mem_write(sp_addr, struct.pack(ptr_fmt, ret_sentinel))
            mu.reg_write(spec["sp"], sp_addr)
            for idx, val in numbered_args.items():
                if idx < len(arg_order):
                    mu.reg_write(reg_map[arg_order[idx]], val)
                slot = sp_addr + ptr_size * (1 + idx)
                mu.mem_write(slot, struct.pack("<I", val & 0xFFFFFFFF))

    # Apply explicit register overrides last (highest priority)
    for name, val in inputs.items():
        key = str(name).strip().lower()
        if key in reg_map:
            mu.reg_write(reg_map[key], _parse_int(val))

    # 5. Virtual heap allocator + mini-libc stub execution hook
    heap_cursor = heap_base
    heap_end = heap_base + heap_size
    heap_allocs: dict[int, int] = {}
    libc_calls: list[dict[str, Any]] = []
    steps = 0

    def _read_call_args(uc: Any, count: int) -> list[int]:
        vals: list[int] = []
        if norm_arch == "x86":
            cur_sp = uc.reg_read(spec["sp"])
            for i in range(count):
                raw = bytes(uc.mem_read(cur_sp + 4 * (1 + i), 4))
                vals.append(struct.unpack("<I", raw)[0])
            return vals
        for i in range(count):
            if i < len(arg_order):
                vals.append(int(uc.reg_read(reg_map[arg_order[i]])))
            else:
                cur_sp = uc.reg_read(spec["sp"])
                off = (0 if spec["lr"] is not None else ptr_size) + shadow_space + (i - len(arg_order)) * ptr_size
                raw = bytes(uc.mem_read(cur_sp + off, ptr_size))
                vals.append(struct.unpack(ptr_fmt, raw)[0])
        return vals

    def _exec_libc_stub(uc: Any, fn_name: str, addr: int) -> None:
        nonlocal heap_cursor
        ret_const = spec["ret_reg"][1]
        ret_v = 0
        call_args: list[int] = []
        try:
            if fn_name == "malloc":
                call_args = _read_call_args(uc, 1)
                sz = max(1, min(call_args[0], 512 * 1024))
                aligned_sz = align_up(sz, 16)
                if heap_cursor + aligned_sz <= heap_end:
                    ptr = heap_cursor
                    heap_cursor += aligned_sz
                    heap_allocs[ptr] = sz
                    ret_v = ptr
                else:
                    ret_v = 0
            elif fn_name == "free":
                call_args = _read_call_args(uc, 1)
                heap_allocs.pop(call_args[0], None)
                ret_v = 0
            elif fn_name == "memcpy":
                call_args = _read_call_args(uc, 3)
                dst, src, n = call_args[0], call_args[1], min(call_args[2], 1024 * 1024)
                if n > 0:
                    buf = bytes(uc.mem_read(src, n))
                    uc.mem_write(dst, buf)
                ret_v = dst
            elif fn_name == "memset":
                call_args = _read_call_args(uc, 3)
                dst, byte_val, n = call_args[0], call_args[1] & 0xFF, min(call_args[2], 1024 * 1024)
                if n > 0:
                    uc.mem_write(dst, bytes([byte_val]) * n)
                ret_v = dst
            elif fn_name == "strlen":
                call_args = _read_call_args(uc, 1)
                ret_v = len(_read_c_string(uc, call_args[0]))
            elif fn_name == "strcmp":
                call_args = _read_call_args(uc, 2)
                s1 = _read_c_string(uc, call_args[0])
                s2 = _read_c_string(uc, call_args[1])
                if s1 == s2:
                    ret_v = 0
                elif s1 < s2:
                    ret_v = (1 << (ptr_size * 8)) - 1  # -1
                else:
                    ret_v = 1
        except Exception as exc:
            if len(libc_calls) < 64:
                libc_calls.append({"func": fn_name, "addr": hex(addr), "error": str(exc)})
            return

        uc.reg_write(ret_const, ret_v)
        if len(libc_calls) < 64:
            libc_calls.append(
                {
                    "func": fn_name,
                    "addr": hex(addr),
                    "args": [hex(a) for a in call_args],
                    "ret": hex(ret_v),
                }
            )
        # If this stub address was a caller-supplied hook outside stub_base,
        # bounce through our native return trampoline at stub_base.
        if not (stub_base <= addr < stub_base + stub_size):
            uc.reg_write(spec["pc"], stub_base | spec["pc_lsb"])

    def _code_hook(uc: Any, addr: int, _size: int, _user_data: Any) -> None:
        nonlocal steps
        steps += 1
        lookup = (addr & ~1) if norm_arch == "thumb" else addr
        fn_name = stub_dispatch.get(lookup)
        if fn_name is not None:
            _exec_libc_stub(uc, fn_name, addr)

    mu.hook_add(UC_HOOK_CODE, _code_hook)

    # 6. UC_HOOK_MEM_UNMAPPED diagnostic report (exact PC, faulting addr, access type, Capstone disasm)
    fault_diagnostic: dict[str, Any] | None = None
    access_names = {
        UC_MEM_READ_UNMAPPED: "READ_UNMAPPED",
        UC_MEM_WRITE_UNMAPPED: "WRITE_UNMAPPED",
        UC_MEM_FETCH_UNMAPPED: "FETCH_UNMAPPED",
    }

    def _unmapped_hook(uc: Any, access: int, address: int, size: int, value: int, _user_data: Any) -> bool:
        nonlocal fault_diagnostic
        pc_now = int(uc.reg_read(spec["pc"]))
        access_str = access_names.get(access, f"UNMAPPED_{access}")
        read_pc = (pc_now & ~1) if norm_arch == "thumb" else pc_now
        insn_bytes = b""
        try:
            insn_bytes = bytes(uc.mem_read(read_pc, 16))
        except Exception:
            insn_bytes = b""
        disasm = _disasm_at_pc(norm_arch, insn_bytes, pc_now)
        diag: dict[str, Any] = {
            "pc": hex(pc_now),
            "fault_addr": hex(address),
            "access_type": access_str,
            "access_size": size,
            "insn_bytes": insn_bytes[:8].hex(),
            "disasm": disasm,
        }
        if access == UC_MEM_WRITE_UNMAPPED:
            diag["write_value"] = hex(value)
        fault_diagnostic = diag
        return False

    mu.hook_add(UC_HOOK_MEM_UNMAPPED, _unmapped_hook)

    # 7. Run bounded emulation (setting LSB bit 0 for Thumb mode!)
    emu_start_pc = start_addr | spec["pc_lsb"]
    timeout_us = max(100_000, int(timeout_ms) * 1000)

    fault = False
    err_msg = ""
    try:
        mu.emu_start(emu_start_pc, end_addr, timeout=timeout_us, count=max(1, int(max_instructions)))
    except UcError as exc:
        fault = True
        err_msg = str(exc)

    out_regs = {name: mu.reg_read(reg_map[name]) for name in spec["out_regs"]}
    ret_name, ret_const = spec["ret_reg"]
    ret_val = mu.reg_read(ret_const)
    pc_val = mu.reg_read(spec["pc"])

    result: dict[str, Any] = {
        "arch": norm_arch,
        "abi": spec["abi"],
        "loader_format": loader_format,
        "registers": out_regs,
        "return_reg": ret_name,
        "return_value": ret_val,
        "pc": hex(pc_val),
        "steps": steps,
        "fault": fault,
        "error": err_msg,
        "libc_calls": libc_calls,
        "memory_layout": {
            "code_base": hex(code_base),
            "code_size": code_size,
            "stack_base": hex(stack_base),
            "stack_size": stack_size,
            "heap_base": hex(heap_base),
            "heap_size": heap_size,
            "stub_base": hex(stub_base),
            "ret_sentinel": hex(ret_sentinel),
            "libc_stubs": {k: hex(v) for k, v in builtin_stub_addrs.items()},
            "segments": mapped_segments_info,
        },
    }
    if fault_diagnostic is not None:
        result["fault_diagnostic"] = fault_diagnostic
    return result


def _run_boundary_stdin() -> int:
    raw = sys.stdin.read()
    req = json.loads(raw)
    arch = _normalize_arch(str(req.get("arch") or "arm64"))
    abi = req.get("abi")
    libc_stubs = req.get("libc_stubs")
    code_hex = str(req.get("code_hex") or "").strip().replace(" ", "").replace("\n", "").replace("\r", "")
    if code_hex.startswith(("0x", "0X")):
        code_hex = code_hex[2:]
    code_bytes = bytes.fromhex(code_hex)
    entry_raw = req.get("entry_addr") or 0
    entry_offset = _parse_int(entry_raw) if entry_raw not in ("", None) else 0
    is_structured = code_bytes[:4] == b"\x7fELF" or code_bytes[:2] == b"MZ"
    if not is_structured and entry_offset >= len(code_bytes):
        # If caller supplied a virtual address (e.g. 0x400000) for an extracted
        # raw function byte buffer, start at offset 0 of the provided slice.
        entry_offset = 0
    stop_raw = req.get("stop_offset") or 0
    stop_offset = _parse_int(stop_raw) if stop_raw not in ("", None) else 0
    max_steps = max(1, min(int(req.get("max_steps") or 10000), 200000))
    timeout_ms = max(100, min(int(req.get("timeout_ms") or 5000), 20000))

    inputs = req.get("inputs")
    if not isinstance(inputs, list) or not inputs:
        inputs = [{}]

    cases = []
    crash_detected = False
    for vec in inputs[:32]:
        vec_dict = vec if isinstance(vec, dict) else {}
        res = emulate_snippet(
            code_bytes,
            arch=arch,
            entry_offset=entry_offset,
            stop_offset=stop_offset,
            regs_in=vec_dict,
            max_instructions=max_steps,
            timeout_ms=timeout_ms,
            abi=abi,
            libc_stubs=libc_stubs,
        )
        if res["fault"]:
            crash_detected = True
        case_out: dict[str, Any] = {
            "input": vec_dict,
            "registers": res["registers"],
            "return_reg": res["return_reg"],
            "return_value": res["return_value"],
            "pc": res["pc"],
            "steps": res["steps"],
            "fault": res["fault"],
            "error": res["error"],
        }
        if res.get("fault_diagnostic"):
            case_out["fault_diagnostic"] = res["fault_diagnostic"]
        if res.get("libc_calls"):
            case_out["libc_calls"] = res["libc_calls"]
        cases.append(case_out)

    print(
        json.dumps(
            {
                "ok": True,
                "arch": arch,
                "code_size": len(code_bytes),
                "entry_offset": hex(entry_offset),
                "crash_detected": crash_detected,
                "cases": cases,
            },
            ensure_ascii=False,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline multi-arch Unicorn differential verifier")
    parser.add_argument("--boundary-stdin", action="store_true", help="Read boundary JSON request from stdin")
    parser.add_argument("--binary", help="Path to raw machine code, ELF, or PE binary")
    parser.add_argument(
        "--arch",
        default="arm64",
        help="Architecture: arm64, arm, thumb, x86_64, x86, mips, mipsel",
    )
    parser.add_argument("--abi", default="auto", help="Calling convention ABI: auto, sysv, win64")
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0, help="Entry offset or VA")
    parser.add_argument("--stop", type=lambda x: int(x, 0), default=0, help="Stop offset/VA (0 = return sentinel)")
    parser.add_argument("--vectors", default="[]", help="JSON array of register input dicts")
    parser.add_argument("--libc-stubs", default="{}", help="JSON map of libc stub names to hook VAs")
    parser.add_argument("--max-steps", type=int, default=10000, help="Max instructions per vector")
    parser.add_argument("--timeout-ms", type=int, default=2000, help="Timeout per vector in milliseconds")
    args = parser.parse_args()

    if args.boundary_stdin:
        return _run_boundary_stdin()

    if not args.binary:
        parser.error("--binary is required unless --boundary-stdin is set")

    data = Path(args.binary).read_bytes()
    vectors = json.loads(args.vectors)
    if not isinstance(vectors, list) or not vectors:
        vectors = [{}]
    libc_stubs = json.loads(args.libc_stubs) if args.libc_stubs else {}

    results = []
    crash_detected = False
    for vec in vectors[:32]:
        res = emulate_snippet(
            data,
            arch=args.arch,
            entry_offset=args.offset,
            stop_offset=args.stop,
            regs_in=vec if isinstance(vec, dict) else {},
            max_instructions=args.max_steps,
            timeout_ms=args.timeout_ms,
            abi=args.abi,
            libc_stubs=libc_stubs,
        )
        if res["fault"]:
            crash_detected = True
        entry_out: dict[str, Any] = {
            "input": vec,
            "output": res["registers"],
            "return_value": res["return_value"],
            "abi": res["abi"],
            "loader_format": res["loader_format"],
            "steps": res["steps"],
            "fault": res["fault"],
            "error": res["error"],
        }
        if res.get("fault_diagnostic"):
            entry_out["fault_diagnostic"] = res["fault_diagnostic"]
        if res.get("libc_calls"):
            entry_out["libc_calls"] = res["libc_calls"]
        results.append(entry_out)

    print(
        json.dumps(
            {
                "arch": _normalize_arch(args.arch),
                "crash_detected": crash_detected,
                "results": results,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
