#!/usr/bin/env python3
"""Offline ARM64 function emulation & multi-vector verification template.

Uses Unicorn Engine to emulate an isolated ARM64 machine-code snippet loaded
from a binary file and compares outputs across test vectors for reproducible
security analysis and differential verification.
"""

import argparse
import json
import sys
from pathlib import Path


def emulate_arm64_snippet(
    code_bytes: bytes,
    entry_offset: int,
    stop_offset: int,
    regs_in: dict[str, int],
    max_instructions: int = 10000,
) -> dict:
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
    )

    code_base = 0x00400000
    code_size = max(0x10000, ((len(code_bytes) + 0xFFF) // 0x1000) * 0x1000)
    stack_base = 0x00800000
    stack_size = 0x00100000
    ret_sentinel = code_base + code_size - 4

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(code_base, code_size)
    mu.mem_map(stack_base, stack_size)
    mu.mem_write(code_base, code_bytes)

    reg_map = {
        "x0": UC_ARM64_REG_X0,
        "x1": UC_ARM64_REG_X1,
        "x2": UC_ARM64_REG_X2,
        "x3": UC_ARM64_REG_X3,
    }
    mu.reg_write(UC_ARM64_REG_SP, stack_base + stack_size - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, ret_sentinel)
    for name, val in regs_in.items():
        key = name.lower()
        if key in reg_map:
            mu.reg_write(reg_map[key], int(val))

    start_addr = code_base + entry_offset
    end_addr = (code_base + stop_offset) if stop_offset > 0 else ret_sentinel
    mu.emu_start(start_addr, end_addr, timeout=2_000_000, count=max_instructions)

    return {
        "x0": mu.reg_read(UC_ARM64_REG_X0),
        "x1": mu.reg_read(UC_ARM64_REG_X1),
        "x2": mu.reg_read(UC_ARM64_REG_X2),
        "x3": mu.reg_read(UC_ARM64_REG_X3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline ARM64 Unicorn differential verifier")
    parser.add_argument("--binary", required=True, help="Path to raw ARM64 code or ELF slice")
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0, help="Entry offset")
    parser.add_argument("--stop", type=lambda x: int(x, 0), default=0, help="Stop offset (0 = LR return)")
    parser.add_argument("--vectors", default="[]", help="JSON array of register input dicts")
    args = parser.parse_args()

    data = Path(args.binary).read_bytes()
    vectors = json.loads(args.vectors)
    if not isinstance(vectors, list) or not vectors:
        vectors = [{"x0": 0, "x1": 0}]

    results = []
    for vec in vectors:
        out = emulate_arm64_snippet(data, args.offset, args.stop, vec)
        results.append({"input": vec, "output": out})

    print(json.dumps({"results": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
