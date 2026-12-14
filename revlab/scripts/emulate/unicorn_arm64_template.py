#!/usr/bin/env python3
"""Offline multi-arch function emulation & multi-vector verification template.

Uses Unicorn Engine to emulate an isolated machine-code snippet (arm64, arm,
x86_64, x86) loaded from a binary file and compares outputs across test vectors.
Computes dynamic non-overlapping stack and return-sentinel memory regions so
binaries >4 MiB never trigger UC_ERR_MAP.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any


def align_up(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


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
        "amd64": "x86_64",
        "x64": "x86_64",
        "i386": "x86",
        "i686": "x86",
    }
    return aliases.get(val, val)


def _arch_spec(arch: str) -> dict[str, Any]:
    from unicorn import (
        UC_ARCH_ARM,
        UC_ARCH_ARM64,
        UC_ARCH_X86,
        UC_MODE_32,
        UC_MODE_64,
        UC_MODE_ARM,
    )
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_EBX,
        UC_X86_REG_ECX,
        UC_X86_REG_EDX,
        UC_X86_REG_ESP,
        UC_X86_REG_RAX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )

    if arch == "arm64":
        return {
            "uc_arch": UC_ARCH_ARM64,
            "uc_mode": UC_MODE_ARM,
            "sp": UC_ARM64_REG_SP,
            "lr": UC_ARM64_REG_LR,
            "ptr_size": 8,
            "regs": {
                "x0": UC_ARM64_REG_X0,
                "x1": UC_ARM64_REG_X1,
                "x2": UC_ARM64_REG_X2,
                "x3": UC_ARM64_REG_X3,
            },
        }
    if arch == "arm":
        return {
            "uc_arch": UC_ARCH_ARM,
            "uc_mode": UC_MODE_ARM,
            "sp": UC_ARM_REG_SP,
            "lr": UC_ARM_REG_LR,
            "ptr_size": 4,
            "regs": {
                "r0": UC_ARM_REG_R0,
                "r1": UC_ARM_REG_R1,
                "r2": UC_ARM_REG_R2,
                "r3": UC_ARM_REG_R3,
            },
        }
    if arch == "x86_64":
        return {
            "uc_arch": UC_ARCH_X86,
            "uc_mode": UC_MODE_64,
            "sp": UC_X86_REG_RSP,
            "lr": None,
            "ptr_size": 8,
            "regs": {
                "rax": UC_X86_REG_RAX,
                "rdi": UC_X86_REG_RDI,
                "rsi": UC_X86_REG_RSI,
                "rdx": UC_X86_REG_RDX,
                "rcx": UC_X86_REG_RCX,
            },
        }
    if arch == "x86":
        return {
            "uc_arch": UC_ARCH_X86,
            "uc_mode": UC_MODE_32,
            "sp": UC_X86_REG_ESP,
            "lr": None,
            "ptr_size": 4,
            "regs": {
                "eax": UC_X86_REG_EAX,
                "ebx": UC_X86_REG_EBX,
                "ecx": UC_X86_REG_ECX,
                "edx": UC_X86_REG_EDX,
            },
        }
    raise ValueError(f"unsupported arch: {arch}")


def emulate_snippet(
    code_bytes: bytes,
    entry_offset: int,
    stop_offset: int,
    regs_in: dict[str, int],
    arch: str = "arm64",
    max_instructions: int = 10000,
) -> dict[str, int]:
    from unicorn import Uc

    norm = _normalize_arch(arch)
    spec = _arch_spec(norm)

    code_base = 0x00400000
    code_size = max(0x10000, align_up(len(code_bytes), 0x1000))
    stack_base = align_up(code_base + len(code_bytes) + 0x10000, 0x10000)
    stack_size = 0x00100000
    sentinel_base = align_up(stack_base + stack_size + 0x10000, 0x10000)
    ret_sentinel = sentinel_base

    mu = Uc(spec["uc_arch"], spec["uc_mode"])
    mu.mem_map(code_base, code_size)
    mu.mem_map(stack_base, stack_size)
    mu.mem_map(sentinel_base, 0x1000)
    mu.mem_write(code_base, code_bytes)

    sp_addr = stack_base + stack_size - 0x1000
    if spec["lr"] is not None:
        mu.reg_write(spec["sp"], sp_addr)
        mu.reg_write(spec["lr"], ret_sentinel)
    else:
        ptr_size = spec["ptr_size"]
        sp_addr -= ptr_size
        mu.mem_write(sp_addr, struct.pack("<Q" if ptr_size == 8 else "<I", ret_sentinel))
        mu.reg_write(spec["sp"], sp_addr)

    reg_map = spec["regs"]
    for name, val in regs_in.items():
        key = name.lower()
        if key in reg_map:
            mu.reg_write(reg_map[key], int(val, 0) if isinstance(val, str) else int(val))

    start_addr = code_base + entry_offset
    end_addr = (code_base + stop_offset) if stop_offset > 0 else ret_sentinel
    mu.emu_start(start_addr, end_addr, timeout=2_000_000, count=max_instructions)

    return {name: mu.reg_read(reg_id) for name, reg_id in reg_map.items()}


def emulate_arm64_snippet(
    code_bytes: bytes,
    entry_offset: int,
    stop_offset: int,
    regs_in: dict[str, int],
    max_instructions: int = 10000,
) -> dict[str, int]:
    return emulate_snippet(
        code_bytes,
        entry_offset=entry_offset,
        stop_offset=stop_offset,
        regs_in=regs_in,
        arch="arm64",
        max_instructions=max_instructions,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline multi-arch Unicorn differential verifier")
    parser.add_argument("--binary", required=True, help="Path to raw machine code or ELF slice")
    parser.add_argument("--arch", default="arm64", help="Architecture: arm64, arm, x86_64, x86")
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0, help="Entry offset")
    parser.add_argument("--stop", type=lambda x: int(x, 0), default=0, help="Stop offset (0 = return sentinel)")
    parser.add_argument("--vectors", default="[]", help="JSON array of register input dicts")
    args = parser.parse_args()

    data = Path(args.binary).read_bytes()
    vectors = json.loads(args.vectors)
    if not isinstance(vectors, list) or not vectors:
        vectors = [{}]

    results = []
    for vec in vectors:
        out = emulate_snippet(data, args.offset, args.stop, vec, arch=args.arch)
        results.append({"input": vec, "output": out})

    print(json.dumps({"arch": _normalize_arch(args.arch), "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
