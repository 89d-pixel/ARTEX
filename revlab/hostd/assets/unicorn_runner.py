#!/usr/bin/env python3
"""Offline multi-architecture Unicorn function emulation & boundary verifier.

Supports arm64, arm, x86_64, and x86. Computes dynamic non-overlapping memory
regions (code, stack, and a dedicated return sentinel page) so binaries >4 MiB
never collide with the stack and trigger UC_ERR_MAP.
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
        "thumb": "arm",
        "amd64": "x86_64",
        "x64": "x86_64",
        "i386": "x86",
        "i686": "x86",
        "x86_32": "x86",
    }
    return aliases.get(val, val)


def _parse_int(val: Any) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val.strip(), 0)
    raise ValueError(f"cannot parse integer from {val!r}")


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
        UC_ARM_REG_SP,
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
            "sp": UC_ARM64_REG_SP,
            "pc": UC_ARM64_REG_PC,
            "lr": UC_ARM64_REG_LR,
            "ret_reg": ("x0", UC_ARM64_REG_X0),
            "ptr_size": 8,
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
    if arch == "arm":
        return {
            "uc_arch": UC_ARCH_ARM,
            "uc_mode": UC_MODE_ARM,
            "sp": UC_ARM_REG_SP,
            "pc": UC_ARM_REG_PC,
            "lr": UC_ARM_REG_LR,
            "ret_reg": ("r0", UC_ARM_REG_R0),
            "ptr_size": 4,
            "regs": {
                "r0": UC_ARM_REG_R0,
                "r1": UC_ARM_REG_R1,
                "r2": UC_ARM_REG_R2,
                "r3": UC_ARM_REG_R3,
            },
            "out_regs": ["r0", "r1", "r2", "r3"],
            "arg_order": ["r0", "r1", "r2", "r3"],
        }
    if arch == "x86_64":
        return {
            "uc_arch": UC_ARCH_X86,
            "uc_mode": UC_MODE_64,
            "sp": UC_X86_REG_RSP,
            "pc": UC_X86_REG_RIP,
            "lr": None,
            "ret_reg": ("rax", UC_X86_REG_RAX),
            "ptr_size": 8,
            "regs": {
                "rax": UC_X86_REG_RAX,
                "rdi": UC_X86_REG_RDI,
                "rsi": UC_X86_REG_RSI,
                "rdx": UC_X86_REG_RDX,
                "rcx": UC_X86_REG_RCX,
                "r8": UC_X86_REG_R8,
                "r9": UC_X86_REG_R9,
            },
            "out_regs": ["rax", "rdi", "rsi", "rdx", "rcx"],
            "arg_order": ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        }
    if arch == "x86":
        return {
            "uc_arch": UC_ARCH_X86,
            "uc_mode": UC_MODE_32,
            "sp": UC_X86_REG_ESP,
            "pc": UC_X86_REG_EIP,
            "lr": None,
            "ret_reg": ("eax", UC_X86_REG_EAX),
            "ptr_size": 4,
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
    raise ValueError(f"unsupported architecture {arch!r} (want arm64, arm, x86_64, x86)")


def emulate_snippet(
    code_bytes: bytes,
    arch: str = "arm64",
    entry_offset: int = 0,
    stop_offset: int = 0,
    regs_in: dict[str, Any] | None = None,
    max_instructions: int = 10000,
    timeout_ms: int = 2000,
) -> dict[str, Any]:
    from unicorn import UC_HOOK_CODE, Uc, UcError

    norm_arch = _normalize_arch(arch)
    spec = _arch_spec(norm_arch)
    if not code_bytes:
        raise ValueError("code buffer is empty")
    if entry_offset < 0 or entry_offset >= len(code_bytes):
        raise ValueError(f"entry_offset 0x{entry_offset:x} out of range (size=0x{len(code_bytes):x})")

    code_base = 0x00400000
    code_size = max(0x10000, align_up(len(code_bytes), 0x1000))
    stack_base = align_up(code_base + len(code_bytes) + 0x10000, 0x10000)
    stack_size = 0x00100000
    sentinel_base = align_up(stack_base + stack_size + 0x10000, 0x10000)
    sentinel_size = 0x1000
    ret_sentinel = sentinel_base

    mu = Uc(spec["uc_arch"], spec["uc_mode"])
    mu.mem_map(code_base, code_size)
    mu.mem_map(stack_base, stack_size)
    mu.mem_map(sentinel_base, sentinel_size)
    mu.mem_write(code_base, code_bytes)

    sp_addr = stack_base + stack_size - 0x1000
    ptr_size = spec["ptr_size"]
    if spec["lr"] is not None:
        mu.reg_write(spec["sp"], sp_addr)
        mu.reg_write(spec["lr"], ret_sentinel)
    else:
        # Push ret_sentinel onto the stack for x86/x86_64 `ret`.
        sp_addr -= ptr_size
        fmt = "<Q" if ptr_size == 8 else "<I"
        mu.mem_write(sp_addr, struct.pack(fmt, ret_sentinel))
        mu.reg_write(spec["sp"], sp_addr)

    inputs = regs_in or {}
    reg_map = spec["regs"]
    # Support both explicit register names (x0/rdi/r0) and generic arg0/arg1... keys.
    for name, val in inputs.items():
        key = str(name).strip().lower()
        if key in reg_map:
            mu.reg_write(reg_map[key], _parse_int(val))
        elif key.startswith("arg") and key[3:].isdigit():
            idx = int(key[3:])
            arg_order = spec["arg_order"]
            if 0 <= idx < len(arg_order):
                mu.reg_write(reg_map[arg_order[idx]], _parse_int(val))
            elif norm_arch == "x86":
                # cdecl stack arguments above return address
                slot = sp_addr + ptr_size * (1 + idx)
                mu.mem_write(slot, struct.pack("<I", _parse_int(val) & 0xFFFFFFFF))

    steps = 0

    def _count_hook(_uc: Any, _addr: int, _size: int, _user_data: Any) -> None:
        nonlocal steps
        steps += 1

    mu.hook_add(UC_HOOK_CODE, _count_hook)

    start_addr = code_base + entry_offset
    end_addr = (code_base + stop_offset) if stop_offset > 0 else ret_sentinel
    timeout_us = max(100_000, int(timeout_ms) * 1000)

    fault = False
    err_msg = ""
    try:
        mu.emu_start(start_addr, end_addr, timeout=timeout_us, count=max(1, int(max_instructions)))
    except UcError as exc:
        fault = True
        err_msg = str(exc)

    out_regs = {name: mu.reg_read(reg_map[name]) for name in spec["out_regs"]}
    ret_name, ret_const = spec["ret_reg"]
    ret_val = mu.reg_read(ret_const)
    pc_val = mu.reg_read(spec["pc"])

    return {
        "arch": norm_arch,
        "registers": out_regs,
        "return_reg": ret_name,
        "return_value": ret_val,
        "pc": hex(pc_val),
        "steps": steps,
        "fault": fault,
        "error": err_msg,
        "memory_layout": {
            "code_base": hex(code_base),
            "code_size": code_size,
            "stack_base": hex(stack_base),
            "stack_size": stack_size,
            "ret_sentinel": hex(ret_sentinel),
        },
    }


def _run_boundary_stdin() -> int:
    raw = sys.stdin.read()
    req = json.loads(raw)
    arch = _normalize_arch(str(req.get("arch") or "arm64"))
    code_hex = str(req.get("code_hex") or "").strip().replace(" ", "").replace("\n", "").replace("\r", "")
    if code_hex.startswith(("0x", "0X")):
        code_hex = code_hex[2:]
    code_bytes = bytes.fromhex(code_hex)
    entry_raw = req.get("entry_addr") or 0
    entry_offset = _parse_int(entry_raw) if entry_raw not in ("", None) else 0
    if entry_offset >= len(code_bytes):
        # If caller supplied a virtual address (e.g. 0x400000) for an extracted
        # function byte buffer, start at offset 0 of the provided slice.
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
        )
        if res["fault"]:
            crash_detected = True
        cases.append(
            {
                "input": vec_dict,
                "registers": res["registers"],
                "return_reg": res["return_reg"],
                "return_value": res["return_value"],
                "pc": res["pc"],
                "steps": res["steps"],
                "fault": res["fault"],
                "error": res["error"],
            }
        )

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
    parser.add_argument("--binary", help="Path to raw machine code or ELF slice")
    parser.add_argument("--arch", default="arm64", help="Architecture: arm64, arm, x86_64, x86")
    parser.add_argument("--offset", type=lambda x: int(x, 0), default=0, help="Entry offset")
    parser.add_argument("--stop", type=lambda x: int(x, 0), default=0, help="Stop offset (0 = return sentinel)")
    parser.add_argument("--vectors", default="[]", help="JSON array of register input dicts")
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
        )
        if res["fault"]:
            crash_detected = True
        results.append(
            {
                "input": vec,
                "output": res["registers"],
                "return_value": res["return_value"],
                "steps": res["steps"],
                "fault": res["fault"],
                "error": res["error"],
            }
        )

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
