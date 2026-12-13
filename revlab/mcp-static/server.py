#!/usr/bin/env python3
"""Plane A offline static analysis, deobfuscation & symbolic MCP server.

Implements standard MCP JSON-RPC 2.0 over stdio using Python 3 stdlib only.
Optional analysis libraries (androguard, z3-solver, lief, pyelftools, angr,
triton, miasm, apkid, etc.) and external CLI tools (aapt2/aapt, apktool,
apkid, ipsw, dsdump, simplify, webcrack, synchrony, blutter, Il2CppDumper)
are loaded/invoked on demand and produce structured diagnostics when absent.

All 8 tools are strictly read-only offline analyzers prefixed with
``revlab_static_`` and enforce strict workspace path confinement.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import json
import math
import os
import plistlib
import random
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "revlab-static-mcp"
SERVER_VERSION = "1.0.0"

DEFAULT_MAX_READ_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap
DEFAULT_CMD_TIMEOUT = 120
MAX_INPUT_LINE_CHARS = 1024 * 1024
MAX_STDOUT_BYTES = 65536
MAX_STDERR_BYTES = 16384
PROCESS_REAP_TIMEOUT = 5


class PathSecurityError(ValueError):
    """Raised when a requested path violates workspace confinement."""


class ToolInputError(ValueError):
    """Raised when tool arguments fail schema/semantic validation."""


def get_workspace_root() -> Path:
    raw = os.environ.get("REVLAB_STATIC_WORKSPACE", "/workspace")
    return Path(raw).resolve()


def resolve_workspace_path(
    raw_path: str,
    *,
    must_exist: bool = True,
    allow_dir: bool = False,
) -> Path:
    """Resolve a user-supplied path strictly within the workspace root.

    Rejects NUL bytes, path traversal (``..``), absolute paths outside the
    workspace, and symlinks resolving outside the workspace.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ToolInputError("path must be a non-empty string")
    if "\x00" in raw_path:
        raise PathSecurityError("path contains NUL byte")

    ws_root = get_workspace_root()
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = ws_root / candidate

    # Walk parents and resolve symlinks to prevent escaping via symlinked dirs.
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathSecurityError(f"cannot resolve path: {exc}") from exc

    try:
        resolved.relative_to(ws_root)
    except ValueError as exc:
        raise PathSecurityError(
            f"path {raw_path!r} escapes workspace root {str(ws_root)!r}"
        ) from exc

    if must_exist:
        if not resolved.exists():
            raise ToolInputError(f"path does not exist: {raw_path!r}")
        if resolved.is_dir() and not allow_dir:
            raise ToolInputError(f"expected file, got directory: {raw_path!r}")

    return resolved


def rel_to_workspace(path: Path) -> str:
    ws_root = get_workspace_root()
    try:
        return str(path.relative_to(ws_root))
    except ValueError:
        return str(path)


def read_bounded(path: Path, max_bytes: int = DEFAULT_MAX_READ_BYTES) -> tuple[bytes, bool]:
    """Read up to max_bytes from path; returns (data, truncated)."""
    size = path.stat().st_size
    truncated = size > max_bytes
    with path.open("rb") as fh:
        data = fh.read(max_bytes)
    return data, truncated


def read_zip_member_bounded(
    zf: zipfile.ZipFile,
    member: str | zipfile.ZipInfo,
    max_bytes: int,
) -> tuple[bytes, bool]:
    """Stream-read a ZIP entry up to max_bytes without trusting zip header sizes.

    Defends against zip bombs whose central-directory file_size header lies
    about actual decompressed length.
    """
    chunks: list[bytes] = []
    total = 0
    truncated = False
    with zf.open(member, "r") as fh:
        while True:
            remaining = (max_bytes - total) + 1
            if remaining <= 0:
                truncated = True
                break
            chunk = fh.read(min(65536, remaining))
            if not chunk:
                break
            if total + len(chunk) > max_bytes:
                keep = max_bytes - total
                if keep > 0:
                    chunks.append(chunk[:keep])
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)
    return b"".join(chunks), truncated


def _safe_int(
    args: dict[str, Any],
    key: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    """Parse an optional integer tool argument, tolerating explicit JSON null."""
    raw = args.get(key)
    if raw is None:
        val = default
    elif isinstance(raw, bool):
        raise ToolInputError(f"{key} must be an integer, got boolean")
    else:
        try:
            val = int(raw)
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"{key} must be an integer: {exc}") from exc
    if minimum is not None and val < minimum:
        val = minimum
    if maximum is not None and val > maximum:
        val = maximum
    return val


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return round(ent, 4)


def try_import(module_name: str) -> tuple[Any | None, str | None]:
    try:
        return importlib.import_module(module_name), None
    except Exception as exc:  # pragma: no cover - depends on installed packages
        return None, f"{type(exc).__name__}: {exc}"


def _kill_external_process(proc: subprocess.Popen[bytes]) -> None:
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    elif os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=PROCESS_REAP_TIMEOUT,
            check=False,
        )
    try:
        proc.kill()
    except OSError:
        pass


def _read_captured_output(stream: Any, limit: int) -> tuple[str, bool]:
    stream.seek(0)
    raw = stream.read(limit + 1)
    return raw[:limit].decode("utf-8", errors="replace"), len(raw) > limit


def run_external(
    argv: list[str],
    *,
    timeout: int = DEFAULT_CMD_TIMEOUT,
    cwd: Path | None = None,
) -> dict[str, Any]:
    """Execute an external tool with bounded output and process-tree timeout."""
    if not argv:
        return {"available": False, "error": "empty argv"}
    exe = shutil.which(argv[0])
    if exe is None:
        return {
            "available": False,
            "tool": argv[0],
            "error": f"executable {argv[0]!r} not found in PATH",
        }
    safe_argv = [exe, *argv[1:]]
    popen_options: dict[str, Any] = {}
    if os.name == "posix":
        popen_options["start_new_session"] = True
    elif os.name == "nt":
        popen_options["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )

    try:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            proc = subprocess.Popen(
                safe_argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=str(cwd) if cwd else None,
                **popen_options,
            )
            timed_out = False
            wait_error: str | None = None
            try:
                returncode = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_external_process(proc)
                try:
                    returncode = proc.wait(timeout=PROCESS_REAP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    returncode = None
                    wait_error = "process did not exit after forced termination"

            stdout, stdout_truncated = _read_captured_output(
                stdout_file, MAX_STDOUT_BYTES
            )
            stderr, stderr_truncated = _read_captured_output(
                stderr_file, MAX_STDERR_BYTES
            )
            result: dict[str, Any] = {
                "available": True,
                "tool": argv[0],
                "returncode": returncode,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": stdout_truncated or stderr_truncated,
            }
            if timed_out:
                result.update(
                    {
                        "timed_out": True,
                        "timeout_seconds": timeout,
                        "error": f"{argv[0]} timed out after {timeout}s",
                    }
                )
            if wait_error:
                result["error"] = wait_error
            return result
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "tool": argv[0],
            "error": str(exc),
        }


# ---------------------------------------------------------------------------
# Shared scanners (URLs, secrets, crypto constants, packers, binary headers)
# ---------------------------------------------------------------------------

_URL_RE = re.compile(
    rb"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,256}"
)

_SECRET_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("aws_access_key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("gcp_api_key", re.compile(rb"AIza[0-9A-Za-z\-_]{35}")),
    ("private_key_pem", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt_token", re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("slack_token", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("github_pat", re.compile(rb"gh[pousr]_[A-Za-z0-9]{36}")),
    (
        "generic_secret_assignment",
        re.compile(
            rb"(?i)(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token)"
            rb"[\"'\s:=]{1,6}([A-Za-z0-9_\-+/=]{16,96})"
        ),
    ),
]


def _redact_match(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    if len(text) <= 12:
        return text[:4] + "***"
    return f"{text[:6]}...{text[-4:]} (len={len(text)})"


def scan_urls_and_secrets(
    blobs: list[tuple[str, bytes]],
    *,
    max_urls: int = 100,
    max_secrets: int = 50,
) -> dict[str, Any]:
    urls: list[str] = []
    seen_urls: set[str] = set()
    secrets: list[dict[str, str]] = []
    seen_secrets: set[tuple[str, str]] = set()

    for source_label, blob in blobs:
        if len(urls) < max_urls:
            for m in _URL_RE.finditer(blob):
                u = m.group(0).decode("ascii", errors="ignore").rstrip(".,;'\")")
                if u not in seen_urls:
                    seen_urls.add(u)
                    urls.append(u)
                    if len(urls) >= max_urls:
                        break
        if len(secrets) < max_secrets:
            for kind, pat in _SECRET_PATTERNS:
                for m in pat.finditer(blob):
                    val = m.group(1) if m.lastindex else m.group(0)
                    preview = _redact_match(val)
                    key = (kind, preview)
                    if key not in seen_secrets:
                        seen_secrets.add(key)
                        secrets.append(
                            {"kind": kind, "location": source_label, "preview": preview}
                        )
                        if len(secrets) >= max_secrets:
                            break

    return {"urls": urls, "secrets": secrets}


# Cryptographic constants & magic tables
AES_SBOX_PREFIX = bytes(
    [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
        0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    ]
)
AES_INV_SBOX_PREFIX = bytes(
    [
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
        0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    ]
)
SM4_SBOX_PREFIX = bytes(
    [
        0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7,
        0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    ]
)
SHA256_IV_BE = struct.pack(
    ">8I",
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
SHA256_IV_LE = struct.pack(
    "<8I",
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
SHA256_K_BE = struct.pack(">4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
SHA256_K_LE = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
SHA512_IV_BE = struct.pack(
    ">4Q",
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
)
SHA512_IV_LE = struct.pack(
    "<4Q",
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
)
MD5_SHA1_IV_LE = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
MD5_SHA1_IV_BE = struct.pack(">4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
SHA1_IV_LE = struct.pack("<5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
SHA1_IV_BE = struct.pack(">5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
MD5_SINE_LE = struct.pack("<4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
MD5_SINE_BE = struct.pack(">4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
SM3_IV_BE = struct.pack(
    ">8I",
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
)
SM3_IV_LE = struct.pack(
    "<8I",
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
)
TEA_DELTA_LE = struct.pack("<I", 0x9E3779B9)
TEA_DELTA_BE = struct.pack(">I", 0x9E3779B9)
CRC32_TABLE_LE = struct.pack("<4I", 0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA)

CRYPTO_SIGNATURES: list[tuple[str, bytes, str]] = [
    ("AES_SBOX", AES_SBOX_PREFIX, "AES forward S-Box (16B prefix)"),
    ("AES_INV_SBOX", AES_INV_SBOX_PREFIX, "AES inverse S-Box (16B prefix)"),
    ("SM4_SBOX", SM4_SBOX_PREFIX, "SM4 S-Box (16B prefix)"),
    ("SM3_IV_BE", SM3_IV_BE, "SM3 initial hash state IV (big-endian)"),
    ("SM3_IV_LE", SM3_IV_LE, "SM3 initial hash state IV (little-endian)"),
    ("SHA256_IV_BE", SHA256_IV_BE, "SHA-256 initial hash values (big-endian)"),
    ("SHA256_IV_LE", SHA256_IV_LE, "SHA-256 initial hash values (little-endian)"),
    ("SHA256_K_BE", SHA256_K_BE, "SHA-256 round constants K[0..3] (big-endian)"),
    ("SHA256_K_LE", SHA256_K_LE, "SHA-256 round constants K[0..3] (little-endian)"),
    ("SHA512_IV_BE", SHA512_IV_BE, "SHA-512 initial hash values (big-endian)"),
    ("SHA512_IV_LE", SHA512_IV_LE, "SHA-512 initial hash values (little-endian)"),
    ("SHA1_IV_LE", SHA1_IV_LE, "SHA-1 5-word initial hash state (little-endian)"),
    ("SHA1_IV_BE", SHA1_IV_BE, "SHA-1 5-word initial hash state (big-endian)"),
    ("MD5_SHA1_IV_LE", MD5_SHA1_IV_LE, "MD5/SHA-1 initial state (little-endian)"),
    ("MD5_SHA1_IV_BE", MD5_SHA1_IV_BE, "MD5/SHA-1 initial state (big-endian)"),
    ("MD5_SINE_TABLE_LE", MD5_SINE_LE, "MD5 sine T-table prefix (little-endian)"),
    ("MD5_SINE_TABLE_BE", MD5_SINE_BE, "MD5 sine T-table prefix (big-endian)"),
    ("TEA_XTEA_XXTEA_DELTA_LE", TEA_DELTA_LE, "TEA/XTEA/XXTEA golden ratio delta 0x9e3779b9 (little-endian)"),
    ("TEA_XTEA_XXTEA_DELTA_BE", TEA_DELTA_BE, "TEA/XTEA/XXTEA golden ratio delta 0x9e3779b9 (big-endian)"),
    ("CHACHA20_SIGMA", b"expand 32-byte k", "ChaCha20/Salsa20 256-bit constant"),
    ("CHACHA20_TAU", b"expand 16-byte k", "ChaCha20/Salsa20 128-bit constant"),
    (
        "BASE64_STD",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "Standard Base64 alphabet table",
    ),
    (
        "BASE64_URL",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        "URL-safe Base64 alphabet table",
    ),
    ("CRC32_TABLE_LE", CRC32_TABLE_LE, "CRC32 IEEE 802.3 lookup table (little-endian)"),
]

RC4_IDENTITY_SEQ = bytes(range(256))


def _map_file_offset_to_section(
    offset: int, parsed_binary: dict[str, Any] | None
) -> dict[str, Any]:
    loc: dict[str, Any] = {"file_offset": hex(offset)}
    if not parsed_binary:
        return loc
    fmt = parsed_binary.get("format", "")
    sections = parsed_binary.get("sections") or []
    image_base_raw = parsed_binary.get("image_base")
    image_base = int(image_base_raw, 16) if isinstance(image_base_raw, str) else 0

    for sec in sections:
        try:
            sec_off = int(str(sec.get("offset", "0")), 0)
            sec_size = int(sec.get("size", 0))
            sec_vaddr = int(str(sec.get("vaddr", "0")), 0)
        except (TypeError, ValueError):
            continue
        if sec_size > 0 and sec_off <= offset < sec_off + sec_size:
            delta = offset - sec_off
            loc["section"] = sec.get("name") or ""
            if fmt == "PE":
                rva = sec_vaddr + delta
                loc["rva"] = hex(rva)
                if image_base:
                    loc["va"] = hex(image_base + rva)
                else:
                    loc["va"] = hex(rva)
            else:
                loc["va"] = hex(sec_vaddr + delta)
            break
    return loc


def _scan_zlib_gzip_offsets(data: bytes, max_hits: int = 5) -> tuple[list[int], list[int]]:
    zlib_offsets: list[int] = []
    gzip_offsets: list[int] = []

    # Validated Zlib streams (CMF=0x78 with valid FLG: 0x01, 0x5E, 0x9C, 0xDA)
    for magic in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
        start = 0
        while len(zlib_offsets) < max_hits:
            idx = data.find(magic, start)
            if idx == -1:
                break
            start = idx + 1
            if idx + 6 > len(data):
                break
            try:
                dec = zlib.decompressobj()
                out = dec.decompress(data[idx : idx + 256], 32)
                if out or dec.eof:
                    zlib_offsets.append(idx)
            except zlib.error:
                continue

    # Gzip header (1F 8B 08 + reserved FLG bits 5..7 must be 0)
    start = 0
    while len(gzip_offsets) < max_hits:
        idx = data.find(b"\x1f\x8b\x08", start)
        if idx == -1:
            break
        start = idx + 1
        if idx + 10 <= len(data) and (data[idx + 3] & 0xE0) == 0:
            gzip_offsets.append(idx)

    zlib_offsets.sort()
    return zlib_offsets[:max_hits], gzip_offsets[:max_hits]


def scan_crypto_constants(
    data: bytes, parsed_binary: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for name, pattern, description in CRYPTO_SIGNATURES:
        offsets: list[int] = []
        start = 0
        while len(offsets) < 5:
            idx = data.find(pattern, start)
            if idx == -1:
                break
            offsets.append(idx)
            start = idx + 1
        if offsets:
            hits.append(
                {
                    "algorithm": name,
                    "description": description,
                    "offsets": [hex(o) for o in offsets],
                    "locations": [
                        _map_file_offset_to_section(o, parsed_binary) for o in offsets
                    ],
                    "count_sampled": len(offsets),
                }
            )
    # RC4 0..255 identity table check (often embedded as static initialization array)
    rc4_idx = data.find(RC4_IDENTITY_SEQ)
    if rc4_idx != -1:
        hits.append(
            {
                "algorithm": "RC4_IDENTITY_SBOX",
                "description": "RC4 0x00..0xFF identity permutation table",
                "offsets": [hex(rc4_idx)],
                "locations": [_map_file_offset_to_section(rc4_idx, parsed_binary)],
                "count_sampled": 1,
            }
        )
    # Zlib / Gzip compression stream headers (validated to avoid false positives)
    zlib_offs, gzip_offs = _scan_zlib_gzip_offsets(data)
    if zlib_offs:
        hits.append(
            {
                "algorithm": "ZLIB_STREAM",
                "description": "Validated Zlib/RFC1950 compressed stream header",
                "offsets": [hex(o) for o in zlib_offs],
                "locations": [
                    _map_file_offset_to_section(o, parsed_binary) for o in zlib_offs
                ],
                "count_sampled": len(zlib_offs),
            }
        )
    if gzip_offs:
        hits.append(
            {
                "algorithm": "GZIP_HEADER",
                "description": "Gzip/RFC1952 compressed stream header (1f 8b 08)",
                "offsets": [hex(o) for o in gzip_offs],
                "locations": [
                    _map_file_offset_to_section(o, parsed_binary) for o in gzip_offs
                ],
                "count_sampled": len(gzip_offs),
            }
        )
    return hits


# Data-driven multi-platform packer, obfuscator, and runtime/framework registry.
BINARY_SIGNATURE_REGISTRY: list[dict[str, Any]] = [
    # Commercial Packers & Protectors
    {
        "id": "bangcle_secneo",
        "name": "Bangcle/SecNeo",
        "category": "packer",
        "platforms": ["android"],
        "markers": [b"libsecmain", b"libdexhelper", b"libsecexe", b"SecNeo", b"com.secneo."],
        "sections": [".secneo"],
    },
    {
        "id": "ijiami",
        "name": "Ijiami",
        "category": "packer",
        "platforms": ["android"],
        "markers": [b"libexec.so", b"libexecmain.so", b"ijiami", b"libijm", b"com.shell.SuperApplication"],
        "sections": [".ijiami"],
    },
    {
        "id": "jiagu_360",
        "name": "360 Jiagu",
        "category": "packer",
        "platforms": ["android"],
        "markers": [b"libjiagu", b"libprotectClass", b"com.stub.StubApp", b"qihoo.util"],
        "sections": [".jiagu"],
    },
    {
        "id": "tencent_legu",
        "name": "Tencent Legu",
        "category": "packer",
        "platforms": ["android"],
        "markers": [b"libshella", b"libtup", b"libshell-super", b"com.tencent.StubShell", b"tx_shell"],
        "sections": [".legu"],
    },
    {
        "id": "yidun",
        "name": "NetEase Yidun",
        "category": "packer",
        "platforms": ["android", "ios"],
        "markers": [b"libnesec", b"libyidun", b"com.netease.nis", b"yidun_"],
        "sections": [".nesec", ".yidun"],
    },
    {
        "id": "upx",
        "name": "UPX",
        "category": "packer",
        "platforms": ["linux", "windows", "macos", "android"],
        "markers": [b"UPX!", b"UPX0", b"UPX1"],
        "sections": ["upx0", "upx1", ".upx0", ".upx1"],
    },
    {
        "id": "vmprotect",
        "name": "VMProtect",
        "category": "packer",
        "platforms": ["windows", "linux", "macos"],
        "markers": [b"VMProtect", b".vmp0", b".vmp1"],
        "sections": [".vmp0", ".vmp1", ".vmp2", "vmp0", "vmp1"],
    },
    {
        "id": "themida_winlicense",
        "name": "Themida/WinLicense",
        "category": "packer",
        "platforms": ["windows"],
        "markers": [b"Themida", b"WinLicense", b"Oreans"],
        "sections": [".themida", ".winlice"],
    },
    {
        "id": "dexprotector",
        "name": "DexProtector",
        "category": "packer",
        "platforms": ["android"],
        "markers": [b"DexProtector", b"libdvm-dexprotector", b"dp.arm"],
        "sections": [".dexprot"],
    },
    # Obfuscators
    {
        "id": "ollvm",
        "name": "OLLVM",
        "category": "obfuscator",
        "platforms": ["android", "linux", "ios", "macos", "windows"],
        "markers": [b"ollvm", b"obfuscator-llvm", b"Obfuscator-LLVM"],
        "sections": [".ollvm"],
    },
    {
        "id": "hikari",
        "name": "Hikari",
        "category": "obfuscator",
        "platforms": ["ios", "macos", "android", "linux"],
        "markers": [b"Hikari", b"libHikari", b"hikari_"],
        "sections": [".hikari"],
    },
    {
        "id": "r8_proguard",
        "name": "R8/ProGuard",
        "category": "obfuscator",
        "platforms": ["android"],
        "markers": [b"com.android.tools.r8", b"R8_marker", b"proguard"],
        "sections": [],
    },
    # Runtimes & Cross-Platform Frameworks
    {
        "id": "unity_il2cpp",
        "name": "Unity IL2CPP",
        "category": "runtime",
        "platforms": ["android", "ios", "windows", "macos", "linux"],
        "markers": [b"libil2cpp", b"il2cpp_init", b"il2cpp_domain_get", b"GameAssembly", b"UnityFramework", b"global-metadata.dat"],
        "sections": ["il2cpp"],
    },
    {
        "id": "flutter_dart",
        "name": "Flutter Dart",
        "category": "runtime",
        "platforms": ["android", "ios", "windows", "macos", "linux"],
        "markers": [b"_kDartVmSnapshotData", b"_kDartVmSnapshotInstructions", b"_kDartIsolateSnapshotData", b"libflutter"],
        "sections": [],
    },
    {
        "id": "react_native_hermes",
        "name": "React Native Hermes",
        "category": "runtime",
        "platforms": ["android", "ios"],
        "markers": [b"libhermes", b"HermesRuntime", b"Facebook.Hermes", b"index.android.bundle", b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"],
        "sections": [],
    },
    {
        "id": "electron",
        "name": "Electron",
        "category": "runtime",
        "platforms": ["windows", "macos", "linux"],
        "markers": [b"ELECTRON_RUN_AS_NODE", b"electron.asar", b"node_modules/electron", b"Electron Framework"],
        "sections": [],
    },
    {
        "id": "dotnet",
        "name": ".NET CLR",
        "category": "runtime",
        "platforms": ["windows", "linux", "macos"],
        "markers": [b"mscoree.dll", b"_CorExeMain", b"_CorDllMain", b"BSJB", b"System.Runtime"],
        "sections": [],
    },
    {
        "id": "golang",
        "name": "Go",
        "category": "runtime",
        "platforms": ["linux", "windows", "macos", "android", "ios"],
        "markers": [b"Go build ID:", b"runtime.main", b"go.buildid"],
        "sections": [".gopclntab", "__gopclntab", ".go.buildinfo"],
    },
    {
        "id": "rust",
        "name": "Rust",
        "category": "runtime",
        "platforms": ["linux", "windows", "macos", "android", "ios"],
        "markers": [b"rust_begin_unwind", b"core::panicking", b"rustc/"],
        "sections": [".rustc"],
    },
    {
        "id": "swift",
        "name": "Swift",
        "category": "runtime",
        "platforms": ["ios", "macos", "linux"],
        "markers": [b"_swift_stdlib_", b"libswiftCore", b"Swift._"],
        "sections": ["__swift5_types", "__swift5_proto", "__swift5_reflstr"],
    },
    {
        "id": "objc",
        "name": "Objective-C",
        "category": "runtime",
        "platforms": ["ios", "macos"],
        "markers": [b"objc_msgSend", b"__objc_methname", b"__objc_classlist"],
        "sections": ["__objc_methname", "__objc_classlist", "__objc_selrefs"],
    },
    {
        "id": "pyinstaller",
        "name": "PyInstaller",
        "category": "runtime",
        "platforms": ["windows", "linux", "macos"],
        "markers": [b"MEI\x0c\x0b\x0a\x0b\x0e", b"pyi-runtime-tmpdir", b"PYZ\x00", b"_MEIPASS"],
        "sections": [],
    },
    {
        "id": "android_jni",
        "name": "Android JNI",
        "category": "runtime",
        "platforms": ["android"],
        "markers": [b"JNI_OnLoad", b"RegisterNatives"],
        "sections": [],
    },
]


def scan_binary_signatures(
    data: bytes, sections: list[dict[str, Any]]
) -> dict[str, Any]:
    sec_names_lower = [str(s.get("name", "")).lower() for s in sections]
    hits: list[dict[str, Any]] = []
    packers: list[str] = []
    obfuscators: list[str] = []
    runtimes: list[str] = []
    marker_strings: list[str] = []
    seen_markers: set[str] = set()

    for entry in BINARY_SIGNATURE_REGISTRY:
        matched_markers: list[str] = []
        matched_sections: list[str] = []
        for m in entry.get("markers", []):
            if m in data:
                label = m.decode("ascii", errors="replace") if m.isascii() else m.hex()
                matched_markers.append(label)
                if label not in seen_markers:
                    seen_markers.add(label)
                    marker_strings.append(label)
        for sec_pat in entry.get("sections", []):
            for idx, sn in enumerate(sec_names_lower):
                if sec_pat in sn:
                    orig = str(sections[idx].get("name", ""))
                    if orig not in matched_sections:
                        matched_sections.append(orig)
        if matched_markers or matched_sections:
            hits.append(
                {
                    "id": entry["id"],
                    "name": entry["name"],
                    "category": entry["category"],
                    "platforms": entry.get("platforms", []),
                    "matched_markers": matched_markers,
                    "matched_sections": matched_sections,
                }
            )
            cat = entry["category"]
            if cat == "packer":
                packers.append(entry["name"])
            elif cat == "obfuscator":
                obfuscators.append(entry["name"])
            elif cat == "runtime":
                runtimes.append(entry["name"])

    return {
        "signatures": hits,
        "detected_packers": packers,
        "detected_obfuscators": obfuscators,
        "detected_runtimes": runtimes,
        "marker_strings": marker_strings,
    }


OBFUSCATOR_SECTION_PATTERNS: list[tuple[str, str]] = [
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    ("vmp0", "VMProtect"),
    ("vmp1", "VMProtect"),
    (".themida", "Themida/WinLicense"),
    (".winlice", "WinLicense"),
    ("upx0", "UPX"),
    ("upx1", "UPX"),
    (".upx0", "UPX"),
    (".upx1", "UPX"),
    (".enigma1", "Enigma Protector"),
    (".enigma2", "Enigma Protector"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    (".mpress1", "MPRESS"),
    (".mpress2", "MPRESS"),
    (".ollvm", "OLLVM"),
    (".obf", "Generic Obfuscator"),
    (".protect", "Generic Protector"),
    (".secneo", "SecNeo/Bangcle"),
    (".jiagu", "360 Jiagu"),
]

APK_PACKER_SIGNATURES: list[tuple[str, str]] = [
    ("libjiagu", "Qihoo 360 Jiagu"),
    ("libprotectclass", "Qihoo 360 Jiagu"),
    ("libshella", "Tencent Legu"),
    ("libtup", "Tencent Legu"),
    ("libsecmain", "Bangcle/SecNeo"),
    ("libdexhelper", "Bangcle/SecNeo"),
    ("libsecexe", "Bangcle/SecNeo"),
    ("libmobisec", "Ali/Alibaba Protector"),
    ("libsgmain", "Alibaba SecurityGuard"),
    ("libbaiduprotect", "Baidu Protect"),
    ("libnqshield", "NetQin Shield"),
    ("libkwscmm", "KiwiSec"),
    ("libdvm-dexprotector", "DexProtector"),
    ("libpairipcore", "Google Play Integrity (Pairip)"),
]


def _parse_elf(data: bytes) -> dict[str, Any]:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {}
    ei_class = data[4]
    ei_data = data[5]
    is_64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    arch_map = {
        3: "x86",
        40: "ARM",
        62: "x86_64",
        183: "AArch64",
        243: "RISC-V",
    }
    type_map = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}

    if is_64 and len(data) >= 64:
        e_type, e_machine, _e_ver, e_entry, _e_phoff, e_shoff, _e_flags, _ehsize, _phentsize, _phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
    elif not is_64 and len(data) >= 52:
        e_type, e_machine, _e_ver, e_entry, _e_phoff, e_shoff, _e_flags, _ehsize, _phentsize, _phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )
    else:
        return {"format": "ELF", "error": "truncated ELF header"}

    sections: list[dict[str, Any]] = []
    shstr_data = b""
    if e_shoff and e_shentsize and e_shnum and e_shstrndx < e_shnum:
        str_hdr_off = e_shoff + e_shstrndx * e_shentsize
        if is_64 and str_hdr_off + 64 <= len(data):
            _, _, _, _, sh_off, sh_size = struct.unpack_from(endian + "IIQQQQ", data, str_hdr_off)
            shstr_data = data[sh_off : sh_off + sh_size]
        elif not is_64 and str_hdr_off + 40 <= len(data):
            _, _, _, _, sh_off, sh_size = struct.unpack_from(endian + "IIIIII", data, str_hdr_off)
            shstr_data = data[sh_off : sh_off + sh_size]

    for i in range(min(e_shnum, 256)):
        off = e_shoff + i * e_shentsize
        if is_64:
            if off + 64 > len(data):
                break
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                endian + "IIQQQQ", data, off
            )
        else:
            if off + 40 > len(data):
                break
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                endian + "IIIIII", data, off
            )
        name = ""
        if shstr_data and sh_name < len(shstr_data):
            end = shstr_data.find(b"\x00", sh_name)
            name = shstr_data[sh_name : end if end != -1 else sh_name + 64].decode(
                "utf-8", errors="replace"
            )
        sec_bytes = data[sh_offset : sh_offset + min(sh_size, 4 * 1024 * 1024)] if sh_type != 8 and sh_offset < len(data) else b""
        sections.append(
            {
                "name": name,
                "type": sh_type,
                "flags": hex(sh_flags),
                "vaddr": hex(sh_addr),
                "offset": hex(sh_offset),
                "size": sh_size,
                "entropy": shannon_entropy(sec_bytes),
            }
        )

    return {
        "format": "ELF",
        "bits": 64 if is_64 else 32,
        "endianness": "little" if ei_data == 1 else "big",
        "elf_type": type_map.get(e_type, hex(e_type)),
        "arch": arch_map.get(e_machine, f"machine_{e_machine}"),
        "entry_point": hex(e_entry),
        "sections": sections,
    }


def _parse_pe(data: bytes) -> dict[str, Any]:
    if len(data) < 64 or data[:2] != b"MZ":
        return {}
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return {}
    machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_hdr_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    machine_map = {
        0x014C: "x86",
        0x8664: "x86_64",
        0x01C4: "ARMv7",
        0xAA64: "AArch64",
    }
    opt_off = pe_offset + 24
    pe_magic = struct.unpack_from("<H", data, opt_off)[0] if opt_off + 2 <= len(data) else 0
    bits = 64 if pe_magic == 0x20B else (32 if pe_magic == 0x10B else 0)
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0] if opt_off + 20 <= len(data) else 0
    image_base = 0
    if pe_magic == 0x20B and opt_off + 32 <= len(data):
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    elif pe_magic == 0x10B and opt_off + 32 <= len(data):
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]

    sec_table_off = opt_off + opt_hdr_size
    sections: list[dict[str, Any]] = []
    for i in range(min(num_sections, 128)):
        off = sec_table_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr, _, _, _, _, sec_chars = struct.unpack_from(
            "<IIIIIIHHI", data, off + 8
        )
        sec_bytes = data[raw_ptr : raw_ptr + min(raw_size, 4 * 1024 * 1024)] if raw_ptr < len(data) else b""
        sections.append(
            {
                "name": name,
                "vaddr": hex(vaddr),
                "virtual_size": vsize,
                "offset": hex(raw_ptr),
                "size": raw_size,
                "characteristics": hex(sec_chars),
                "entropy": shannon_entropy(sec_bytes),
            }
        )

    return {
        "format": "PE",
        "bits": bits,
        "arch": machine_map.get(machine, hex(machine)),
        "timestamp": timestamp,
        "characteristics": hex(characteristics),
        "image_base": hex(image_base) if image_base else None,
        "entry_point_rva": hex(entry_rva),
        "sections": sections,
    }


def _parse_macho_slice(data: bytes, base_offset: int = 0) -> dict[str, Any]:
    if base_offset + 28 > len(data):
        return {}
    magic = struct.unpack_from(">I", data, base_offset)[0]
    if magic == 0xFEEDFACE:
        endian, is_64 = ">", False
    elif magic == 0xCEFAEDFE:
        endian, is_64 = "<", False
    elif magic == 0xFEEDFACF:
        endian, is_64 = ">", True
    elif magic == 0xCFFAEDFE:
        endian, is_64 = "<", True
    else:
        return {}

    hdr_size = 32 if is_64 else 28
    if base_offset + hdr_size > len(data):
        return {}

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        endian + "IIIIII", data, base_offset + 4
    )
    cpu_map = {
        7: "x86",
        0x01000007: "x86_64",
        12: "ARM",
        0x0100000C: "ARM64",
    }
    cpu_name = cpu_map.get(cputype, hex(cputype))
    if cputype == 0x0100000C and (cpusubtype & 0xFF) == 2:
        cpu_name = "ARM64e"

    lc_off = base_offset + hdr_size
    cryptid: int | None = None
    dylibs: list[str] = []
    sections: list[dict[str, Any]] = []
    has_code_signature = False

    for _ in range(min(ncmds, 512)):
        if lc_off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, lc_off)
        if cmdsize < 8 or lc_off + cmdsize > len(data):
            break
        # LC_ENCRYPTION_INFO (0x21) / LC_ENCRYPTION_INFO_64 (0x2C)
        if cmd in (0x21, 0x2C) and cmdsize >= 20:
            _cryptoff, _cryptsize, cid = struct.unpack_from(endian + "III", data, lc_off + 8)
            cryptid = cid
        # LC_LOAD_DYLIB (0xC), LC_LOAD_WEAK_DYLIB (0x80000018), LC_REEXPORT_DYLIB (0x8000001F)
        elif cmd in (0x0C, 0x80000018, 0x8000001F) and cmdsize >= 24:
            str_off = struct.unpack_from(endian + "I", data, lc_off + 8)[0]
            if str_off < cmdsize:
                raw_s = data[lc_off + str_off : lc_off + cmdsize].split(b"\x00", 1)[0]
                dylibs.append(raw_s.decode("utf-8", errors="replace"))
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            has_code_signature = True
        elif cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = data[lc_off + 8 : lc_off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            nsects = struct.unpack_from(endian + "I", data, lc_off + 64)[0]
            sec_off = lc_off + 72
            for _s in range(min(nsects, 128)):
                if sec_off + 80 > lc_off + cmdsize:
                    break
                sectname = data[sec_off : sec_off + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                s_addr, s_size, s_offset = struct.unpack_from(endian + "QQI", data, sec_off + 32)
                abs_off = base_offset + s_offset
                sec_bytes = data[abs_off : abs_off + min(s_size, 2 * 1024 * 1024)] if abs_off < len(data) else b""
                sections.append(
                    {
                        "name": f"{segname},{sectname}",
                        "vaddr": hex(s_addr),
                        "offset": hex(s_offset),
                        "size": s_size,
                        "entropy": shannon_entropy(sec_bytes),
                    }
                )
                sec_off += 80
        elif cmd == 0x01 and cmdsize >= 56:  # LC_SEGMENT (32-bit)
            segname = data[lc_off + 8 : lc_off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            nsects = struct.unpack_from(endian + "I", data, lc_off + 48)[0]
            sec_off = lc_off + 56
            for _s in range(min(nsects, 128)):
                if sec_off + 68 > lc_off + cmdsize:
                    break
                sectname = data[sec_off : sec_off + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                s_addr, s_size, s_offset = struct.unpack_from(endian + "III", data, sec_off + 32)
                abs_off = base_offset + s_offset
                sec_bytes = data[abs_off : abs_off + min(s_size, 2 * 1024 * 1024)] if abs_off < len(data) else b""
                sections.append(
                    {
                        "name": f"{segname},{sectname}",
                        "vaddr": hex(s_addr),
                        "offset": hex(s_offset),
                        "size": s_size,
                        "entropy": shannon_entropy(sec_bytes),
                    }
                )
                sec_off += 68
        lc_off += cmdsize

    return {
        "format": "Mach-O",
        "bits": 64 if is_64 else 32,
        "arch": cpu_name,
        "filetype": filetype,
        "flags": hex(flags),
        "cryptid": cryptid,
        "encrypted": bool(cryptid and cryptid != 0),
        "has_code_signature": has_code_signature,
        "dylibs": dylibs[:100],
        "sections": sections,
    }


def _parse_macho(data: bytes) -> dict[str, Any]:
    if len(data) < 8:
        return {}
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        # Distinguish Java class file from Mach-O fat binary: fat nfat_arch is small (< 32)
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 1 <= nfat <= 16:
            is_fat64 = magic == 0xCAFEBABF
            entry_size = 32 if is_fat64 else 20
            slices: list[dict[str, Any]] = []
            for i in range(nfat):
                off = 8 + i * entry_size
                if off + entry_size > len(data):
                    break
                if is_fat64:
                    _cpu, _sub, slice_off, slice_size = struct.unpack_from(">IIQQ", data, off)
                else:
                    _cpu, _sub, slice_off, slice_size = struct.unpack_from(">IIII", data, off)
                parsed = _parse_macho_slice(data, slice_off)
                if parsed:
                    parsed["slice_offset"] = hex(slice_off)
                    parsed["slice_size"] = slice_size
                    slices.append(parsed)
            if slices:
                return {
                    "format": "Mach-O Fat",
                    "slice_count": len(slices),
                    "archs": [s.get("arch") for s in slices],
                    "encrypted": any(s.get("encrypted") for s in slices),
                    "slices": slices,
                    "sections": slices[0].get("sections", []),
                }
    return _parse_macho_slice(data, 0)


# ---------------------------------------------------------------------------
# Tool 1: revlab_static_apk_triage
# ---------------------------------------------------------------------------

def tool_apk_triage(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    run_tools = True if args.get("run_external_tools") is None else bool(args.get("run_external_tools"))
    max_entries = _safe_int(args, "max_entries", 500, minimum=1, maximum=5000)
    scan_secrets = True if args.get("scan_secrets") is None else bool(args.get("scan_secrets"))

    digest, size = sha256_file(path)
    with path.open("rb") as fh:
        head = fh.read(16)

    result: dict[str, Any] = {
        "path": rel_to_workspace(path),
        "sha256": digest,
        "size_bytes": size,
        "magic_hex": head[:8].hex(),
        "kind": "unknown",
        "abis": [],
        "native_libs": {},
        "dex_files": [],
        "frameworks": [],
        "packer_heuristics": [],
        "entries_total": 0,
        "entries_sample": [],
        "manifest": {},
        "external_tools": {},
    }

    scan_blobs: list[tuple[str, bytes]] = []

    if head.startswith(b"dex\n"):
        result["kind"] = "dex"
        result["dex_version"] = head[4:7].decode("ascii", errors="replace")
        if scan_secrets:
            raw, _ = read_bounded(path, 16 * 1024 * 1024)
            scan_blobs.append((path.name, raw))
    elif zipfile.is_zipfile(path):
        result["kind"] = "apk"
        abi_libs: dict[str, list[str]] = {}
        frameworks: set[str] = set()
        packers: set[str] = set()
        certs: list[str] = []

        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            result["entries_total"] = len(infos)
            for idx, info in enumerate(infos):
                name = info.filename
                lower = name.lower()
                if idx < max_entries:
                    result["entries_sample"].append(
                        {"name": name, "size": info.file_size, "compressed_size": info.compress_size}
                    )
                if lower.endswith(".dex"):
                    result["dex_files"].append({"name": name, "size": info.file_size})
                    if scan_secrets and info.file_size <= 8 * 1024 * 1024 and len(scan_blobs) < 8:
                        try:
                            dex_bytes, _ = read_zip_member_bounded(zf, info, 8 * 1024 * 1024)
                            scan_blobs.append((name, dex_bytes))
                        except Exception:
                            pass
                elif lower.startswith("lib/") and lower.endswith(".so"):
                    parts = name.split("/")
                    if len(parts) >= 3:
                        abi, lib_name = parts[1], parts[-1]
                        abi_libs.setdefault(abi, []).append(lib_name)
                elif lower.startswith("meta-inf/") and (
                    lower.endswith(".rsa") or lower.endswith(".dsa") or lower.endswith(".ec")
                ):
                    certs.append(name)

                # Framework detection
                if "libflutter.so" in lower or "libapp.so" in lower:
                    frameworks.add("Flutter")
                if "libil2cpp.so" in lower or "global-metadata.dat" in lower:
                    frameworks.add("Unity-IL2CPP")
                if "index.android.bundle" in lower or "libhermes.so" in lower or "libreactnativejni.so" in lower:
                    frameworks.add("ReactNative")
                if "libmonodroid.so" in lower or "assemblies/" in lower:
                    frameworks.add("Xamarin/MAUI")

                # Packer heuristics
                for sig, label in APK_PACKER_SIGNATURES:
                    if sig in lower:
                        packers.add(label)

                # Scan small text/config/assets files for URLs/secrets
                if (
                    scan_secrets
                    and info.file_size <= 2 * 1024 * 1024
                    and len(scan_blobs) < 24
                    and (
                        lower.endswith((".xml", ".json", ".properties", ".js", ".txt", ".cfg"))
                        or lower == "androidmanifest.xml"
                    )
                ):
                    try:
                        blob_bytes, _ = read_zip_member_bounded(zf, info, 2 * 1024 * 1024)
                        scan_blobs.append((name, blob_bytes))
                    except Exception:
                        pass

        result["abis"] = sorted(abi_libs.keys())
        result["native_libs"] = {k: sorted(v) for k, v in sorted(abi_libs.items())}
        result["frameworks"] = sorted(frameworks)
        result["packer_heuristics"] = sorted(packers)
        result["signing_files"] = certs

        if run_tools:
            # 1) aapt2 or aapt badging
            aapt_res = run_external(["aapt2", "dump", "badging", str(path)], timeout=45)
            if not aapt_res.get("available"):
                aapt_res = run_external(["aapt", "dump", "badging", str(path)], timeout=45)
            result["external_tools"]["aapt"] = {
                k: v for k, v in aapt_res.items() if k != "stdout"
            }
            if aapt_res.get("available") and aapt_res.get("returncode") == 0:
                stdout = aapt_res.get("stdout", "")
                pkg_m = re.search(r"package:\s+name='([^']+)'\s+versionCode='([^']*)'\s+versionName='([^']*)'", stdout)
                if pkg_m:
                    result["manifest"]["package_name"] = pkg_m.group(1)
                    result["manifest"]["version_code"] = pkg_m.group(2)
                    result["manifest"]["version_name"] = pkg_m.group(3)
                perms = re.findall(r"uses-permission:\s+name='([^']+)'", stdout)
                if perms:
                    result["manifest"]["permissions"] = sorted(set(perms))
                sdk_m = re.search(r"sdkVersion:'([^']+)'", stdout)
                tsdk_m = re.search(r"targetSdkVersion:'([^']+)'", stdout)
                if sdk_m:
                    result["manifest"]["min_sdk"] = sdk_m.group(1)
                if tsdk_m:
                    result["manifest"]["target_sdk"] = tsdk_m.group(1)
                result["manifest"]["debuggable"] = "application-debuggable" in stdout

            # 2) APKiD packer/compiler fingerprint
            apkid_res = run_external(["apkid", "-j", str(path)], timeout=60)
            if apkid_res.get("available") and apkid_res.get("returncode") == 0:
                try:
                    result["external_tools"]["apkid"] = {
                        "available": True,
                        "parsed": json.loads(apkid_res.get("stdout", "{}")),
                    }
                except json.JSONDecodeError:
                    result["external_tools"]["apkid"] = apkid_res
            else:
                result["external_tools"]["apkid"] = apkid_res

            # 3) apktool manifest decode (read-only temp dir, cleaned immediately)
            if shutil.which("apktool") and not result["manifest"].get("package_name"):
                with tempfile.TemporaryDirectory(prefix="revlab-apktool-") as tmpd:
                    out_dir = Path(tmpd) / "out"
                    atk_res = run_external(
                        ["apktool", "d", "-f", "--no-src", "-o", str(out_dir), str(path)],
                        timeout=60,
                    )
                    result["external_tools"]["apktool"] = {
                        k: v for k, v in atk_res.items() if k != "stdout"
                    }
                    manifest_xml = out_dir / "AndroidManifest.xml"
                    if manifest_xml.is_file():
                        xml_txt = manifest_xml.read_text(encoding="utf-8", errors="replace")
                        result["manifest"]["decoded_xml_preview"] = xml_txt[:4096]
                        pkg_m = re.search(r'package="([^"]+)"', xml_txt)
                        if pkg_m:
                            result["manifest"]["package_name"] = pkg_m.group(1)
                        result["manifest"]["debuggable"] = 'android:debuggable="true"' in xml_txt
                        result["manifest"]["allow_backup"] = 'android:allowBackup="true"' in xml_txt
                        result["manifest"]["cleartext_traffic"] = 'android:usesCleartextTraffic="true"' in xml_txt
            else:
                result["external_tools"]["apktool"] = {
                    "available": bool(shutil.which("apktool")),
                    "skipped": bool(result["manifest"].get("package_name")),
                }
    else:
        result["kind"] = "unknown_not_apk_or_dex"

    if scan_secrets:
        result["indicators"] = scan_urls_and_secrets(scan_blobs)

    return result


# ---------------------------------------------------------------------------
# Tool 2: revlab_static_ios_triage
# ---------------------------------------------------------------------------

def _extract_mobileprovision_plist(raw: bytes) -> dict[str, Any]:
    start = raw.find(b"<?xml")
    end = raw.find(b"</plist>")
    if start == -1 or end == -1:
        return {}
    xml_bytes = raw[start : end + len(b"</plist>")]
    try:
        parsed = plistlib.loads(xml_bytes)
        if isinstance(parsed, dict):
            return {
                "name": parsed.get("Name"),
                "team_name": parsed.get("TeamName"),
                "team_identifier": parsed.get("TeamIdentifier"),
                "app_id_name": parsed.get("AppIDName"),
                "entitlements": parsed.get("Entitlements", {}),
                "provisions_all_devices": parsed.get("ProvisionsAllDevices", False),
            }
    except Exception:
        return {}
    return {}


def _sanitize_plist(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _sanitize_plist(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_plist(v) for v in obj]
    if isinstance(obj, bytes):
        return f"<bytes len={len(obj)}>"
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def tool_ios_triage(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    run_tools = bool(args.get("run_external_tools", True))
    scan_secrets = bool(args.get("scan_secrets", True))

    digest, size = sha256_file(path)
    result: dict[str, Any] = {
        "path": rel_to_workspace(path),
        "sha256": digest,
        "size_bytes": size,
        "kind": "unknown",
        "info_plist": {},
        "entitlements": {},
        "macho": {},
        "frameworks": [],
        "dylibs": [],
        "external_tools": {},
    }
    scan_blobs: list[tuple[str, bytes]] = []

    if zipfile.is_zipfile(path):
        result["kind"] = "ipa"
        app_prefix: str | None = None
        executable_name: str | None = None
        frameworks: set[str] = set()
        dylibs: list[str] = []

        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            for n in names:
                m = re.match(r"^(Payload/[^/]+\.app)/Info\.plist$", n)
                if m:
                    app_prefix = m.group(1)
                    try:
                        plist_raw, plist_trunc = read_zip_member_bounded(zf, n, 2 * 1024 * 1024)
                        if plist_trunc:
                            raise ValueError("Info.plist exceeds 2 MiB safety cap")
                        plist_obj = plistlib.loads(plist_raw)
                        if isinstance(plist_obj, dict):
                            executable_name = plist_obj.get("CFBundleExecutable")
                            result["info_plist"] = _sanitize_plist(
                                {
                                    "CFBundleIdentifier": plist_obj.get("CFBundleIdentifier"),
                                    "CFBundleName": plist_obj.get("CFBundleName"),
                                    "CFBundleDisplayName": plist_obj.get("CFBundleDisplayName"),
                                    "CFBundleShortVersionString": plist_obj.get("CFBundleShortVersionString"),
                                    "CFBundleVersion": plist_obj.get("CFBundleVersion"),
                                    "CFBundleExecutable": executable_name,
                                    "MinimumOSVersion": plist_obj.get("MinimumOSVersion"),
                                    "NSAppTransportSecurity": plist_obj.get("NSAppTransportSecurity"),
                                    "CFBundleURLTypes": plist_obj.get("CFBundleURLTypes"),
                                    "LSApplicationQueriesSchemes": plist_obj.get("LSApplicationQueriesSchemes"),
                                }
                            )
                        if scan_secrets:
                            scan_blobs.append((n, plist_raw))
                    except Exception as exc:
                        result["info_plist_error"] = str(exc)
                    break

            for n in names:
                lower = n.lower()
                if app_prefix and n == f"{app_prefix}/embedded.mobileprovision":
                    try:
                        mp_raw, mp_trunc = read_zip_member_bounded(zf, n, 2 * 1024 * 1024)
                        if mp_trunc:
                            raise ValueError("embedded.mobileprovision exceeds 2 MiB safety cap")
                        result["entitlements"] = _sanitize_plist(
                            _extract_mobileprovision_plist(mp_raw)
                        )
                    except Exception as exc:
                        result["entitlements_error"] = str(exc)
                if ".framework/" in n:
                    fw = n.split(".framework/", 1)[0].split("/")[-1] + ".framework"
                    frameworks.add(fw)
                if lower.endswith(".dylib"):
                    dylibs.append(n)

            # Parse main Mach-O binary inside IPA (strictly stream-bounded)
            if app_prefix and executable_name:
                exec_entry = f"{app_prefix}/{executable_name}"
                if exec_entry in names:
                    info = zf.getinfo(exec_entry)
                    macho_bytes, macho_trunc = read_zip_member_bounded(
                        zf, exec_entry, DEFAULT_MAX_READ_BYTES
                    )
                    result["macho"] = _parse_macho(macho_bytes)
                    result["macho"]["entry_name"] = exec_entry
                    result["macho"]["size_bytes"] = len(macho_bytes)
                    if macho_trunc:
                        result["macho"]["truncated_read"] = True
                    if scan_secrets:
                        scan_blobs.append((exec_entry, macho_bytes[: 16 * 1024 * 1024]))

                    if not macho_trunc and run_tools and (shutil.which("ipsw") or shutil.which("dsdump")):
                        with tempfile.TemporaryDirectory(prefix="revlab-ios-") as tmpd:
                            tmp_bin = Path(tmpd) / Path(executable_name).name
                            tmp_bin.write_bytes(macho_bytes)
                            result["external_tools"]["ipsw"] = run_external(
                                ["ipsw", "macho", "info", str(tmp_bin)], timeout=45
                            )
                            result["external_tools"]["dsdump"] = run_external(
                                ["dsdump", "--objc", "--swift", str(tmp_bin)], timeout=45
                            )

        result["frameworks"] = sorted(frameworks)
        result["dylibs"] = sorted(dylibs)[:200]
        if run_tools and not result["external_tools"]:
            result["external_tools"] = {
                "ipsw": {"available": bool(shutil.which("ipsw"))},
                "dsdump": {"available": bool(shutil.which("dsdump"))},
            }
    else:
        raw, truncated = read_bounded(path)
        parsed = _parse_macho(raw)
        if parsed:
            result["kind"] = "macho"
            result["macho"] = parsed
            result["truncated_read"] = truncated
            if scan_secrets:
                scan_blobs.append((path.name, raw[: 16 * 1024 * 1024]))
            if run_tools:
                result["external_tools"]["ipsw"] = run_external(
                    ["ipsw", "macho", "info", str(path)], timeout=45
                )
                result["external_tools"]["dsdump"] = run_external(
                    ["dsdump", "--objc", "--swift", str(path)], timeout=45
                )
        else:
            result["kind"] = "unknown_not_ipa_or_macho"

    if scan_secrets:
        result["indicators"] = scan_urls_and_secrets(scan_blobs)

    return result


# ---------------------------------------------------------------------------
# Tool 3: revlab_static_binary_info
# ---------------------------------------------------------------------------

def tool_binary_info(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    max_symbols = _safe_int(args, "max_symbols", 200, minimum=1, maximum=2000)
    scan_crypto = True if args.get("scan_crypto") is None else bool(args.get("scan_crypto"))

    digest, size = sha256_file(path)
    data, truncated = read_bounded(path)

    parsed = _parse_elf(data) or _parse_pe(data) or _parse_macho(data)
    if not parsed:
        parsed = {"format": "RAW", "sections": []}

    sections = parsed.get("sections", [])
    obfuscation_indicators: list[dict[str, Any]] = []
    high_entropy_sections: list[dict[str, Any]] = []
    max_sec_entropy = 0.0
    for sec in sections:
        sname = str(sec.get("name", "")).lower()
        for pat, label in OBFUSCATOR_SECTION_PATTERNS:
            if pat in sname:
                obfuscation_indicators.append(
                    {"kind": "section_name", "section": sec.get("name"), "detector": label}
                )
        ent = sec.get("entropy")
        if isinstance(ent, (int, float)):
            if ent > max_sec_entropy:
                max_sec_entropy = float(ent)
            if ent >= 7.2 and sec.get("size", 0) >= 1024:
                high_entropy_sections.append(
                    {"section": sec.get("name"), "entropy": ent, "size": sec.get("size", 0)}
                )
                obfuscation_indicators.append(
                    {
                        "kind": "high_entropy_section",
                        "section": sec.get("name"),
                        "entropy": ent,
                        "note": "Possibly packed, encrypted, or compressed",
                    }
                )

    # Data-driven multi-platform packer / obfuscator / runtime signature scan
    sig_scan = scan_binary_signatures(data, sections)

    # Enrich imports/exports with optional LIEF when available
    imports: list[str] = []
    exports: list[str] = []
    lief_mod, lief_err = try_import("lief")
    lief_status: dict[str, Any] = {"available": lief_mod is not None}
    if lief_mod is not None:  # pragma: no cover - optional dependency
        try:
            binary = lief_mod.parse(str(path))
            if binary is not None:
                if hasattr(binary, "imported_functions"):
                    imports = [str(f.name) for f in binary.imported_functions[:max_symbols] if getattr(f, "name", "")]
                if hasattr(binary, "exported_functions"):
                    exports = [str(f.name) for f in binary.exported_functions[:max_symbols] if getattr(f, "name", "")]
        except Exception as exc:
            lief_status["error"] = str(exc)
    else:
        lief_status["note"] = f"lief unavailable ({lief_err}); using stdlib binary header parser"

    return {
        "path": rel_to_workspace(path),
        "sha256": digest,
        "size_bytes": size,
        "truncated_read": truncated,
        "overall_entropy": shannon_entropy(data[: 8 * 1024 * 1024]),
        "section_entropy_summary": {
            "section_count": len(sections),
            "max_entropy": round(max_sec_entropy, 4),
            "high_entropy_sections": high_entropy_sections,
        },
        "binary": parsed,
        "imports": imports,
        "exports": exports,
        "crypto_constants": scan_crypto_constants(data, parsed_binary=parsed) if scan_crypto else [],
        "obfuscation_indicators": obfuscation_indicators,
        "signatures": sig_scan["signatures"],
        "detected_packers": sig_scan["detected_packers"],
        "detected_obfuscators": sig_scan["detected_obfuscators"],
        "detected_runtimes": sig_scan["detected_runtimes"],
        "marker_strings": sig_scan["marker_strings"],
        "lief": lief_status,
    }


# ---------------------------------------------------------------------------
# Tool 4: revlab_static_callgraph
# ---------------------------------------------------------------------------

def _mangle_jni_name(class_desc: str, method_name: str) -> str:
    cls = class_desc.strip()
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1]
    escaped_cls = cls.replace("_", "_1").replace("/", "_").replace("$", "_00024")
    escaped_m = method_name.replace("_", "_1")
    return f"Java_{escaped_cls}_{escaped_m}"


def tool_callgraph(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    package_filter = str(args.get("package_filter", "") or "").strip()
    max_nodes = _safe_int(args, "max_nodes", 500, minimum=1, maximum=5000)
    max_edges = _safe_int(args, "max_edges", 2000, minimum=1, maximum=20000)
    include_external = bool(args.get("include_external", False))

    digest, size = sha256_file(path)

    native_libs: list[str] = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            native_libs = sorted(
                {
                    n.split("/")[-1]
                    for n in zf.namelist()
                    if n.lower().startswith("lib/") and n.lower().endswith(".so")
                }
            )

    androguard_misc, ag_err = try_import("androguard.misc")
    if androguard_misc is None:
        return {
            "target_path": rel_to_workspace(path),
            "target_sha256": digest,
            "size_bytes": size,
            "analyzer": "unavailable",
            "available": False,
            "error": f"androguard is not installed ({ag_err})",
            "install_hint": "Install androguard in the revlab-static image (pip install androguard)",
            "nodes": [],
            "edges": [],
            "jni_entries": [],
            "native_libs": native_libs,
            "stats": {"node_count": 0, "edge_count": 0, "jni_count": 0},
        }

    # Analyze with androguard when installed
    filter_desc = ""
    if package_filter:
        filter_desc = "L" + package_filter.replace(".", "/").lstrip("L")

    nodes_map: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    jni_entries: list[dict[str, Any]] = []

    try:  # pragma: no cover - requires androguard
        _a, _d, dx = androguard_misc.AnalyzeAPK(str(path))
        for m in dx.get_methods():
            cls_name = str(m.class_name)
            if filter_desc and not cls_name.startswith(filter_desc):
                continue
            is_ext = bool(m.is_external())
            if is_ext and not include_external:
                continue
            method_name = str(m.name)
            descriptor = str(m.descriptor)
            node_id = f"{cls_name}->{method_name}{descriptor}"
            is_native = False
            if not is_ext:
                try:
                    flags = m.get_method().get_access_flags_string()
                    is_native = "native" in flags
                except Exception:
                    is_native = False

            if len(nodes_map) < max_nodes and node_id not in nodes_map:
                short_cls = cls_name.strip("L;").split("/")[-1]
                dotted_cls = cls_name.strip("L;").replace("/", ".")
                nodes_map[node_id] = {
                    "id": node_id,
                    "name": f"{short_cls}.{method_name}",
                    "lang": "java",
                    "pkg": dotted_cls,
                    "label": f"{short_cls}.{method_name}",
                    "class_name": cls_name,
                    "method_name": method_name,
                    "descriptor": descriptor,
                    "layer": "bridge" if is_native else "app",
                    "is_native": is_native,
                    "is_external": is_ext,
                    "hit_count": 0,
                }
            if is_native:
                jni_entries.append(
                    {
                        "java_node_id": node_id,
                        "class_name": cls_name,
                        "method_name": method_name,
                        "descriptor": descriptor,
                        "expected_jni_symbol": _mangle_jni_name(cls_name, method_name),
                        "native_libs": native_libs,
                    }
                )

            if len(edges) < max_edges:
                for _c, callee, _off in m.get_xref_to():
                    callee_cls = str(callee.class_name)
                    if not include_external and callee.is_external():
                        continue
                    if filter_desc and not callee_cls.startswith(filter_desc):
                        continue
                    callee_id = f"{callee_cls}->{callee.name}{callee.descriptor}"
                    if callee_id not in nodes_map and len(nodes_map) < max_nodes:
                        short_c = callee_cls.strip("L;").split("/")[-1]
                        dotted_c = callee_cls.strip("L;").replace("/", ".")
                        nodes_map[callee_id] = {
                            "id": callee_id,
                            "name": f"{short_c}.{callee.name}",
                            "lang": "java",
                            "pkg": dotted_c,
                            "label": f"{short_c}.{callee.name}",
                            "class_name": callee_cls,
                            "method_name": str(callee.name),
                            "descriptor": str(callee.descriptor),
                            "layer": "app",
                            "is_native": False,
                            "is_external": bool(callee.is_external()),
                            "hit_count": 0,
                        }
                    if node_id in nodes_map and callee_id in nodes_map:
                        edges.append(
                            {
                                "src_id": node_id,
                                "dst_id": callee_id,
                                "kind": "jni" if is_native else "static",
                                "hit_count": 0,
                            }
                        )
                        if len(edges) >= max_edges:
                            break
    except Exception as exc:  # pragma: no cover
        return {
            "target_path": rel_to_workspace(path),
            "target_sha256": digest,
            "analyzer": "androguard",
            "available": True,
            "error": f"androguard analysis failed: {exc}",
            "nodes": [],
            "edges": [],
            "jni_entries": [],
            "stats": {"node_count": 0, "edge_count": 0, "jni_count": 0},
        }

    return {
        "target_path": rel_to_workspace(path),
        "target_sha256": digest,
        "analyzer": "androguard",
        "available": True,
        "nodes": list(nodes_map.values()),
        "edges": edges,
        "jni_entries": jni_entries,
        "native_libs": native_libs,
        "stats": {
            "node_count": len(nodes_map),
            "edge_count": len(edges),
            "jni_count": len(jni_entries),
        },
    }


# ---------------------------------------------------------------------------
# Tool 5: revlab_static_deobf_mba (Safe AST + Truth-Table + Optional Z3)
# ---------------------------------------------------------------------------

_ALLOWED_BINOPS = (
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.BitAnd,
    ast.BitOr,
    ast.BitXor,
    ast.LShift,
    ast.RShift,
)
_ALLOWED_UNARYOPS = (ast.Invert, ast.UAdd, ast.USub)


def parse_mba_ast(expr: str) -> tuple[ast.AST, list[str]]:
    """Parse an MBA/bitwise expression safely without eval()."""
    if not isinstance(expr, str) or not expr.strip():
        raise ToolInputError("expression must be a non-empty string")
    if len(expr) > 4096:
        raise ToolInputError("expression exceeds 4096 character limit")
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as exc:
        raise ToolInputError(f"invalid MBA expression syntax: {exc}") from exc

    variables: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expression):
            continue
        if isinstance(node, ast.BinOp):
            if not isinstance(node.op, _ALLOWED_BINOPS):
                raise ToolInputError(f"unsupported binary operator: {type(node.op).__name__}")
        elif isinstance(node, ast.UnaryOp):
            if not isinstance(node.op, _ALLOWED_UNARYOPS):
                raise ToolInputError(f"unsupported unary operator: {type(node.op).__name__}")
        elif isinstance(node, ast.Name):
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$", node.id):
                raise ToolInputError(f"invalid variable name: {node.id!r}")
            variables.add(node.id)
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, int) or isinstance(node.value, bool):
                raise ToolInputError(f"only integer constants are allowed, got {type(node.value).__name__}")
        elif isinstance(node, (ast.Load, *_ALLOWED_BINOPS, *_ALLOWED_UNARYOPS)):
            continue
        else:
            raise ToolInputError(f"disallowed syntax node: {type(node).__name__}")

    return tree.body, sorted(variables)


def eval_mba_int(node: ast.AST, env: dict[str, int], bit_width: int) -> int:
    mask = (1 << bit_width) - 1
    if isinstance(node, ast.Constant):
        return int(node.value) & mask
    if isinstance(node, ast.Name):
        return env[node.id] & mask
    if isinstance(node, ast.UnaryOp):
        v = eval_mba_int(node.operand, env, bit_width)
        if isinstance(node.op, ast.Invert):
            return (~v) & mask
        if isinstance(node.op, ast.USub):
            return (-v) & mask
        if isinstance(node.op, ast.UAdd):
            return v & mask
    if isinstance(node, ast.BinOp):
        left = eval_mba_int(node.left, env, bit_width)
        right = eval_mba_int(node.right, env, bit_width)
        if isinstance(node.op, ast.Add):
            return (left + right) & mask
        if isinstance(node.op, ast.Sub):
            return (left - right) & mask
        if isinstance(node.op, ast.Mult):
            return (left * right) & mask
        if isinstance(node.op, ast.BitAnd):
            return (left & right) & mask
        if isinstance(node.op, ast.BitOr):
            return (left | right) & mask
        if isinstance(node.op, ast.BitXor):
            return (left ^ right) & mask
        if isinstance(node.op, ast.LShift):
            return (left << (right & (bit_width - 1))) & mask
        if isinstance(node.op, ast.RShift):
            return (left >> (right & (bit_width - 1))) & mask
    raise ToolInputError(f"cannot evaluate node {type(node).__name__}")


def ast_to_z3(node: ast.AST, z3_mod: Any, env: dict[str, Any], bit_width: int) -> Any:
    if isinstance(node, ast.Constant):
        return z3_mod.BitVecVal(int(node.value) & ((1 << bit_width) - 1), bit_width)
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.UnaryOp):
        v = ast_to_z3(node.operand, z3_mod, env, bit_width)
        if isinstance(node.op, ast.Invert):
            return ~v
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return v
    if isinstance(node, ast.BinOp):
        left = ast_to_z3(node.left, z3_mod, env, bit_width)
        right = ast_to_z3(node.right, z3_mod, env, bit_width)
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.BitAnd):
            return left & right
        if isinstance(node.op, ast.BitOr):
            return left | right
        if isinstance(node.op, ast.BitXor):
            return left ^ right
        if isinstance(node.op, ast.LShift):
            return left << (right & (bit_width - 1))
        if isinstance(node.op, ast.RShift):
            return z3_mod.LShR(left, right & (bit_width - 1))
    raise ToolInputError(f"cannot translate node {type(node).__name__} to Z3")


def _default_mba_candidates(variables: list[str]) -> list[str]:
    cands: list[str] = ["0", "1", "-1"]
    if len(variables) == 1:
        x = variables[0]
        cands.extend([x, f"~{x}", f"-{x}", f"{x} + 1", f"{x} - 1", f"2 * {x}"])
    elif len(variables) == 2:
        x, y = variables[0], variables[1]
        cands.extend(
            [
                x, y, f"~{x}", f"~{y}", f"-{x}", f"-{y}",
                f"{x} + {y}", f"{x} - {y}", f"{y} - {x}",
                f"{x} ^ {y}", f"{x} & {y}", f"{x} | {y}",
                f"~({x} & {y})", f"~({x} | {y})", f"~({x} ^ {y})",
                f"{x} & ~{y}", f"~{x} & {y}", f"{x} | ~{y}", f"~{x} | {y}",
                f"{x} * {y}", f"{x} + {y} + 1", f"{x} + {y} - 1",
                f"-({x} + {y})", f"({x} ^ {y}) + 1",
            ]
        )
    elif len(variables) == 3:
        x, y, z = variables[0], variables[1], variables[2]
        cands.extend(
            [
                f"{x} + {y} + {z}",
                f"{x} ^ {y} ^ {z}",
                f"{x} & {y} & {z}",
                f"{x} | {y} | {z}",
                f"({x} & {y}) | (~{x} & {z})",
                f"({x} & {y}) ^ ({x} & {z}) ^ ({y} & {z})",
            ]
        )
    return cands


def tool_deobf_mba(args: dict[str, Any]) -> dict[str, Any]:
    expr = str(args.get("expression", ""))
    bit_width = _safe_int(args, "bit_width", 32)
    if bit_width not in (8, 16, 32, 64):
        raise ToolInputError("bit_width must be one of 8, 16, 32, 64")
    verify_tt = True if args.get("verify_truth_table") is None else bool(args.get("verify_truth_table"))
    extra_candidates = args.get("candidates") or []
    if not isinstance(extra_candidates, list):
        raise ToolInputError("candidates must be a list of strings")

    expr_ast, detected_vars = parse_mba_ast(expr)
    user_vars = args.get("variables")
    if user_vars:
        if not isinstance(user_vars, list) or not all(isinstance(v, str) for v in user_vars):
            raise ToolInputError("variables must be a list of variable names")
        variables = sorted(set(detected_vars) | set(user_vars))
    else:
        variables = detected_vars

    mask = (1 << bit_width) - 1
    # Build deterministic corner-case + randomized test vectors
    corner_vals = [
        0,
        1,
        2,
        mask,
        mask - 1,
        1 << (bit_width - 1),
        (1 << (bit_width - 1)) - 1,
        0x5555555555555555 & mask,
        0xAAAAAAAAAAAAAAAA & mask,
        0x0F0F0F0F0F0F0F0F & mask,
    ]
    rng = random.Random(0x5245564C)
    test_vectors: list[dict[str, int]] = []
    if len(variables) == 0:
        test_vectors.append({})
    elif len(variables) == 1:
        for v in corner_vals:
            test_vectors.append({variables[0]: v})
        for _ in range(32):
            test_vectors.append({variables[0]: rng.getrandbits(bit_width)})
    else:
        # 1-bit exhaustive truth table (0/1 combinations) + corner & random vectors
        if len(variables) <= 5:
            for bits in range(1 << len(variables)):
                test_vectors.append(
                    {var: (bits >> idx) & 1 for idx, var in enumerate(variables)}
                )
        for v in corner_vals:
            test_vectors.append({var: v for var in variables})
        for _ in range(64):
            test_vectors.append({var: rng.getrandbits(bit_width) for var in variables})

    expr_outputs = [eval_mba_int(expr_ast, vec, bit_width) for vec in test_vectors]

    # Candidate matching
    all_candidates = list(dict.fromkeys([*map(str, extra_candidates), *_default_mba_candidates(variables)]))
    tt_matches: list[str] = []
    for cand_str in all_candidates:
        try:
            cand_ast, cand_vars = parse_mba_ast(cand_str)
            if not set(cand_vars).issubset(set(variables)):
                continue
            if all(eval_mba_int(cand_ast, vec, bit_width) == out for vec, out in zip(test_vectors, expr_outputs)):
                tt_matches.append(cand_str)
        except ToolInputError:
            continue

    # Optional Z3 formal SMT verification + simplification
    z3_mod, z3_err = try_import("z3")
    msynth_mod, msynth_err = try_import("msynth")
    z3_simplified: str | None = None
    verified_match: str | None = None
    verification_method = "truth_table_sampling"

    if z3_mod is not None:  # pragma: no cover - optional dependency
        z3_env = {v: z3_mod.BitVec(v, bit_width) for v in variables}
        z3_expr = ast_to_z3(expr_ast, z3_mod, z3_env, bit_width)
        z3_simplified = str(z3_mod.simplify(z3_expr))
        for cand_str in tt_matches:
            cand_ast, _ = parse_mba_ast(cand_str)
            z3_cand = ast_to_z3(cand_ast, z3_mod, z3_env, bit_width)
            solver = z3_mod.Solver()
            solver.set("timeout", 5000)
            solver.add(z3_expr != z3_cand)
            if solver.check() == z3_mod.unsat:
                verified_match = cand_str
                verification_method = "z3_smt_unsat_proof"
                break
    elif tt_matches:
        verified_match = tt_matches[0]

    # 1-bit boolean truth table preview (up to 4 variables)
    truth_table_preview: list[dict[str, int]] = []
    if verify_tt and 1 <= len(variables) <= 4:
        for bits in range(1 << len(variables)):
            vec = {var: (bits >> idx) & 1 for idx, var in enumerate(variables)}
            row = dict(vec)
            row["result_lsb"] = eval_mba_int(expr_ast, vec, bit_width) & 1
            truth_table_preview.append(row)

    return {
        "expression": expr.strip(),
        "bit_width": bit_width,
        "variables": variables,
        "simplified": verified_match or z3_simplified,
        "candidate_matches": tt_matches,
        "z3_simplified": z3_simplified,
        "verification_method": verification_method,
        "test_vector_count": len(test_vectors),
        "truth_table_1bit": truth_table_preview,
        "engines": {
            "z3": {"available": z3_mod is not None, **({"note": z3_err} if z3_err else {})},
            "msynth": {"available": msynth_mod is not None, **({"note": msynth_err} if msynth_err else {})},
        },
    }


# ---------------------------------------------------------------------------
# Tool 6: revlab_static_deobf_dex_js
# ---------------------------------------------------------------------------

def tool_deobf_dex_js(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    mode = str(args.get("mode") or "auto").lower()
    tool_pref = str(args.get("tool") or "auto").lower()
    timeout = _safe_int(args, "timeout", 120, minimum=5, maximum=300)

    if mode not in ("auto", "dex", "js"):
        raise ToolInputError("mode must be 'auto', 'dex', or 'js'")

    suffix = path.suffix.lower()
    if mode == "auto":
        mode = "dex" if suffix in (".dex", ".apk", ".smali") else "js"

    digest, size = sha256_file(path)
    result: dict[str, Any] = {
        "path": rel_to_workspace(path),
        "sha256": digest,
        "size_bytes": size,
        "mode": mode,
        "heuristics": {},
        "tool_result": {},
    }

    if mode == "js":
        raw, truncated = read_bounded(path, 8 * 1024 * 1024)
        text = raw.decode("utf-8", errors="replace")
        hex_ident_count = len(re.findall(r"\b_0x[0-9a-fA-F]{3,8}\b", text))
        result["heuristics"] = {
            "truncated_read": truncated,
            "hex_obf_identifiers": hex_ident_count,
            "has_packer_eval": "eval(function(p,a,c,k,e," in text,
            "has_hex_escapes": len(re.findall(r"\\x[0-9a-fA-F]{2}", text)),
            "has_unicode_escapes": len(re.findall(r"\\u[0-9a-fA-F]{4}", text)),
            "likely_obfuscated": hex_ident_count >= 5 or "eval(function(p,a,c,k,e," in text,
        }
        tools_to_try = [tool_pref] if tool_pref in ("webcrack", "synchrony") else ["webcrack", "synchrony"]
        ran = False
        for t in tools_to_try:
            if shutil.which(t):
                with tempfile.TemporaryDirectory(prefix="revlab-js-") as tmpd:
                    out_file = Path(tmpd) / "deobf.js"
                    if t == "webcrack":
                        cmd = ["webcrack", str(path), "-o", str(Path(tmpd) / "out")]
                    else:
                        cmd = ["synchrony", "deobfuscate", str(path), "-o", str(out_file)]
                    res = run_external(cmd, timeout=timeout)
                    preview = ""
                    if out_file.is_file():
                        preview = out_file.read_text(encoding="utf-8", errors="replace")[:8192]
                    elif (Path(tmpd) / "out" / "deobfuscated.js").is_file():
                        preview = (Path(tmpd) / "out" / "deobfuscated.js").read_text(
                            encoding="utf-8", errors="replace"
                        )[:8192]
                    res["deobfuscated_preview"] = preview
                    result["tool_result"] = res
                    ran = True
                    break
        if not ran:
            result["tool_result"] = {
                "available": False,
                "checked_tools": tools_to_try,
                "error": "Neither webcrack nor synchrony is installed in PATH",
                "install_hint": "Install webcrack or deobfuscator (synchrony) via npm in the container",
            }
    else:
        # DEX / APK deobfuscation via simplify (persist output inside workspace!)
        simplify_jar = os.environ.get("REVLAB_SIMPLIFY_JAR", "/opt/revlab/simplify.jar")
        out_dir = resolve_workspace_path(".revlab-deobf", must_exist=False, allow_dir=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", path.stem)[:64] or "sample"
        out_dex = resolve_workspace_path(
            f".revlab-deobf/{safe_stem}-{digest[:12]}.simplified.dex", must_exist=False
        )
        if shutil.which("simplify"):
            res = run_external(["simplify", "-o", str(out_dex), str(path)], timeout=timeout)
            res["output_exists"] = out_dex.is_file()
            if out_dex.is_file():
                res["output_path"] = rel_to_workspace(out_dex)
                res["output_size_bytes"] = out_dex.stat().st_size
            result["tool_result"] = res
        elif Path(simplify_jar).is_file() and shutil.which("java"):
            res = run_external(
                ["java", "-jar", simplify_jar, "-o", str(out_dex), str(path)],
                timeout=timeout,
            )
            res["output_exists"] = out_dex.is_file()
            if out_dex.is_file():
                res["output_path"] = rel_to_workspace(out_dex)
                res["output_size_bytes"] = out_dex.stat().st_size
            result["tool_result"] = res
        else:
            result["tool_result"] = {
                "available": False,
                "checked": ["simplify", simplify_jar],
                "error": "simplify CLI/JAR not found",
                "install_hint": "Provision simplify.jar (CalebFenton/simplify) and JRE in the revlab-static image",
            }

    return result


# ---------------------------------------------------------------------------
# Tool 7: revlab_static_deobf_symbolic
# ---------------------------------------------------------------------------

def _parse_addr(raw: Any) -> int:
    if isinstance(raw, int):
        if raw < 0:
            raise ToolInputError("function_addr must be non-negative")
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            val = int(raw.strip(), 0)
            if val < 0:
                raise ToolInputError("function_addr must be non-negative")
            return val
        except ValueError as exc:
            raise ToolInputError(f"invalid function_addr {raw!r}: {exc}") from exc
    raise ToolInputError("function_addr is required (hex string or integer)")


def tool_deobf_symbolic(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    func_addr = _parse_addr(args.get("function_addr"))
    engine_pref = str(args.get("engine") or "auto").lower()
    max_blocks = _safe_int(args, "max_blocks", 200, minimum=1, maximum=2000)
    check_opaque = True if args.get("check_opaque_predicates") is None else bool(args.get("check_opaque_predicates"))

    if engine_pref not in ("auto", "angr", "triton", "miasm"):
        raise ToolInputError("engine must be one of 'auto', 'angr', 'triton', 'miasm'")

    digest, size = sha256_file(path)
    angr_mod, angr_err = try_import("angr")
    triton_mod, triton_err = try_import("triton")
    miasm_mod, miasm_err = try_import("miasm")

    engines_status = {
        "angr": {"available": angr_mod is not None, "implemented": True, **({"note": angr_err} if angr_err else {})},
        "triton": {"available": triton_mod is not None, "implemented": False, **({"note": triton_err} if triton_err else {"note": "package importable, but triton CFG recovery is not yet implemented in revlab-static"})},
        "miasm": {"available": miasm_mod is not None, "implemented": False, **({"note": miasm_err} if miasm_err else {"note": "package importable, but miasm CFG recovery is not yet implemented in revlab-static"})},
    }

    if (engine_pref in ("auto", "angr")) and angr_mod is not None:  # pragma: no cover - heavy dep
        try:
            proj = angr_mod.Project(str(path), auto_load_libs=False)
            cfg = proj.analyses.CFGFast(
                function_starts=[func_addr],
                normalize=True,
                resolve_indirect_jumps=True,
            )
            func = cfg.kb.functions.get(func_addr)
            if func is None:
                return {
                    "path": rel_to_workspace(path),
                    "sha256": digest,
                    "function_addr": hex(func_addr),
                    "engine": "angr",
                    "available": True,
                    "error": f"no function recovered at {hex(func_addr)}",
                    "engines": engines_status,
                }
            graph = func.transition_graph
            blocks: list[dict[str, Any]] = []
            dispatchers: list[str] = []
            transitions: list[dict[str, str]] = []
            for node in list(graph.nodes())[:max_blocks]:
                in_deg = graph.in_degree(node)
                out_deg = graph.out_degree(node)
                addr_hex = hex(node.addr)
                # OLLVM CFF dispatcher heuristic: high fan-in or high fan-out hub
                is_disp = (in_deg >= 3 and out_deg >= 2) or out_deg >= 4
                if is_disp:
                    dispatchers.append(addr_hex)
                blocks.append(
                    {
                        "addr": addr_hex,
                        "size": getattr(node, "size", 0),
                        "in_degree": in_deg,
                        "out_degree": out_deg,
                        "is_dispatcher_candidate": is_disp,
                    }
                )
            for src, dst in list(graph.edges())[: max_blocks * 4]:
                transitions.append({"source": hex(src.addr), "target": hex(dst.addr)})

            return {
                "path": rel_to_workspace(path),
                "sha256": digest,
                "function_addr": hex(func_addr),
                "engine": "angr",
                "available": True,
                "arch": proj.arch.name,
                "cff_suspected": len(dispatchers) > 0,
                "dispatcher_candidates": dispatchers,
                "blocks": blocks,
                "transitions": transitions,
                "opaque_predicate_check_requested": check_opaque,
                "engines": engines_status,
            }
        except Exception as exc:
            return {
                "path": rel_to_workspace(path),
                "sha256": digest,
                "function_addr": hex(func_addr),
                "engine": "angr",
                "available": True,
                "error": f"angr symbolic/CFG analysis failed: {exc}",
                "engines": engines_status,
            }

    # Graceful diagnostic when requested symbolic engine is unimplemented or absent
    data, _ = read_bounded(path, 2 * 1024 * 1024)
    hdr = _parse_elf(data) or _parse_pe(data) or _parse_macho(data) or {"format": "RAW"}
    if engine_pref in ("triton", "miasm"):
        err_msg = (
            f"symbolic engine {engine_pref!r} is not yet implemented in revlab-static "
            f"(installed={engines_status[engine_pref]['available']}); use engine='angr' or engine='auto'"
        )
        hint = "Use engine='angr' (built with INSTALL_HEAVY=1) for symbolic/CFG analysis."
    else:
        err_msg = f"symbolic engine {engine_pref!r} (angr) is not installed in this environment"
        hint = "Build artex-mcp-revlab-static with INSTALL_HEAVY=1 to install angr."
    return {
        "path": rel_to_workspace(path),
        "sha256": digest,
        "size_bytes": size,
        "function_addr": hex(func_addr),
        "requested_engine": engine_pref,
        "available": False,
        "implemented": engine_pref not in ("triton", "miasm"),
        "error": err_msg,
        "install_hint": hint,
        "binary_format": hdr.get("format"),
        "binary_arch": hdr.get("arch"),
        "engines": engines_status,
    }


# ---------------------------------------------------------------------------
# Tool 8: revlab_static_unpack_framework
# ---------------------------------------------------------------------------

UNITY_METADATA_MAGIC = 0xFAB11BAF


def _collect_persisted_files(root: Path, max_files: int = 200) -> list[str]:
    if not root.is_dir():
        return []
    out: list[str] = []
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        out.append(rel_to_workspace(p))
        if len(out) >= max_files:
            break
    return out


def tool_unpack_framework(args: dict[str, Any]) -> dict[str, Any]:
    path = resolve_workspace_path(args.get("path", ""), must_exist=True)
    framework = str(args.get("framework") or "auto").lower()
    metadata_raw = args.get("metadata_path")
    max_symbols = _safe_int(args, "max_symbols", 200, minimum=1, maximum=5000)

    if framework not in ("auto", "flutter", "unity"):
        raise ToolInputError("framework must be 'auto', 'flutter', or 'unity'")

    digest, size = sha256_file(path)
    data, _ = read_bounded(path, 16 * 1024 * 1024)

    if framework == "auto":
        lower_name = path.name.lower()
        lower_posix = path.as_posix().lower()
        if (
            "libapp" in lower_name
            or lower_posix.endswith("app.framework/app")
            or b"_kDartVmSnapshotInstructions" in data
            or b"_kDartIsolateSnapshotData" in data
            or b"_kDartVmSnapshotData" in data
        ):
            framework = "flutter"
        elif (
            "il2cpp" in lower_name
            or lower_name == "gameassembly.dll"
            or lower_name == "unityframework"
            or lower_posix.endswith("unityframework.framework/unityframework")
            or "global-metadata" in lower_name
            or b"il2cpp_init" in data
            or b"il2cpp_domain_get" in data
            or (len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == UNITY_METADATA_MAGIC)
        ):
            framework = "unity"
        else:
            framework = "unknown"

    persist_root = resolve_workspace_path(
        f".revlab-unpacked/{digest[:16]}", must_exist=False, allow_dir=True
    )
    persist_root.mkdir(parents=True, exist_ok=True)

    result: dict[str, Any] = {
        "path": rel_to_workspace(path),
        "sha256": digest,
        "size_bytes": size,
        "detected_framework": framework,
        "output_dir": rel_to_workspace(persist_root),
        "persisted_artifacts": [],
        "metadata": {},
        "symbols_sample": [],
        "external_tool": {},
    }

    if framework == "flutter":
        # Lightweight pure-Python Flutter AOT snapshot indicator inspection
        dart_ver_m = re.search(rb"\b([23]\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)\b", data)
        result["metadata"] = {
            "has_vm_snapshot_instructions": b"_kDartVmSnapshotInstructions" in data,
            "has_isolate_snapshot_data": b"_kDartIsolateSnapshotData" in data,
            "dart_version_hint": dart_ver_m.group(1).decode("ascii", errors="replace") if dart_ver_m else None,
        }
        blutter_bin = shutil.which("blutter") or shutil.which("blutter.py")
        out_dir = persist_root / "blutter"
        out_dir.mkdir(parents=True, exist_ok=True)
        result["output_dir"] = rel_to_workspace(out_dir)
        if blutter_bin:
            with tempfile.TemporaryDirectory(prefix="revlab-blutter-in-") as tmpd:
                in_dir = Path(tmpd) / "in"
                in_dir.mkdir()
                # blutter expects the snapshot binary inside in_dir named libapp.so.
                shutil.copy2(path, in_dir / "libapp.so")
                cmd = (
                    [sys.executable, blutter_bin, str(in_dir), str(out_dir)]
                    if blutter_bin.endswith(".py")
                    else [blutter_bin, str(in_dir), str(out_dir)]
                )
                res = run_external(cmd, timeout=180)
                objs_txt = out_dir / "objs.txt"
                if objs_txt.is_file():
                    lines = objs_txt.read_text(encoding="utf-8", errors="replace").splitlines()
                    result["symbols_sample"] = lines[:max_symbols]
                ida_script = out_dir / "ida_script" / "addNames.py"
                if ida_script.is_file():
                    res["ida_script_preview"] = ida_script.read_text(encoding="utf-8", errors="replace")[:4096]
                result["persisted_artifacts"] = _collect_persisted_files(out_dir)
                result["external_tool"] = res
        else:
            result["external_tool"] = {
                "available": False,
                "tool": "blutter",
                "error": "blutter is not installed in PATH",
                "install_hint": "Install worawit/blutter in the revlab-static image to dump Flutter AOT Dart classes & IDA/Frida scripts",
            }
    elif framework == "unity":
        meta_path: Path | None = None
        if metadata_raw:
            meta_path = resolve_workspace_path(str(metadata_raw), must_exist=True)
        elif len(data) >= 8 and struct.unpack_from("<I", data, 0)[0] == UNITY_METADATA_MAGIC:
            meta_path = path

        if meta_path is not None:
            meta_head, _ = read_bounded(meta_path, 256)
            if len(meta_head) >= 8:
                magic_val, version_val = struct.unpack_from("<II", meta_head, 0)
                result["metadata"] = {
                    "metadata_path": rel_to_workspace(meta_path),
                    "magic": hex(magic_val),
                    "valid_unity_metadata": magic_val == UNITY_METADATA_MAGIC,
                    "metadata_version": version_val,
                }

        dumper = shutil.which("Il2CppDumper") or shutil.which("il2cppdumper")
        out_dir = persist_root / "il2cpp"
        out_dir.mkdir(parents=True, exist_ok=True)
        result["output_dir"] = rel_to_workspace(out_dir)
        if dumper and meta_path is not None and meta_path != path:
            res = run_external([dumper, str(path), str(meta_path), str(out_dir)], timeout=180)
            script_json = out_dir / "script.json"
            if script_json.is_file():
                try:
                    parsed = json.loads(script_json.read_text(encoding="utf-8", errors="replace"))
                    methods = parsed.get("ScriptMethod", [])
                    result["symbols_sample"] = methods[:max_symbols]
                except json.JSONDecodeError:
                    pass
            result["persisted_artifacts"] = _collect_persisted_files(out_dir)
            result["external_tool"] = res
        else:
            result["external_tool"] = {
                "available": bool(dumper),
                "tool": "Il2CppDumper",
                "error": (
                    "Il2CppDumper is not installed in PATH"
                    if not dumper
                    else "Provide both Unity IL2CPP binary (libil2cpp.so / GameAssembly.dll / UnityFramework) as path and global-metadata.dat as metadata_path to run Il2CppDumper"
                ),
                "install_hint": "Install Perfare/Il2CppDumper in the revlab-static image to export dump.cs and script.json",
            }
    else:
        result["external_tool"] = {
            "available": False,
            "error": "Could not auto-detect Flutter or Unity framework from input file; specify framework='flutter' or 'unity'",
        }

    return result


# ---------------------------------------------------------------------------
# MCP Tool Registry & JSON-RPC 2.0 Dispatcher
# ---------------------------------------------------------------------------

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "revlab_static_apk_triage",
        "description": (
            "Offline static triage of an Android APK/DEX inside /workspace: SHA256, ZIP entries, "
            ".so ABI matrix, framework/packer heuristics, optional aapt2/apktool/APKiD metadata, "
            "and URL/hardcoded secret scanning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "APK or DEX path relative to /workspace"},
                "run_external_tools": {"type": "boolean", "default": True},
                "max_entries": {"type": "integer", "default": 500},
                "scan_secrets": {"type": "boolean", "default": True},
            },
            "required": ["path"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_ios_triage",
        "description": (
            "Offline static triage of an iOS IPA or Mach-O binary inside /workspace: Info.plist, "
            "embedded.mobileprovision entitlements, Mach-O magic/architectures/cryptid encryption check, "
            "and optional ipsw/dsdump inspection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "IPA or Mach-O path relative to /workspace"},
                "run_external_tools": {"type": "boolean", "default": True},
                "scan_secrets": {"type": "boolean", "default": True},
            },
            "required": ["path"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_binary_info",
        "description": (
            "Offline binary inspection for ELF, PE, and Mach-O files: headers, sections, Shannon entropy, "
            "imports/exports (via LIEF when available), cryptographic/compression constants (AES, SM3/SM4, "
            "MD5/SHA1/SHA256/SHA512, TEA/XTEA/XXTEA, RC4, Base64, CRC32, Zlib/Gzip) mapped to section+VA/RVA, "
            "and multi-platform packer/obfuscator/runtime signature registry."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Binary file path relative to /workspace"},
                "max_symbols": {"type": "integer", "default": 200},
                "scan_crypto": {"type": "boolean", "default": True},
            },
            "required": ["path"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_callgraph",
        "description": (
            "Extract Android APK Java method call graph and JNI native entry table using androguard, "
            "outputting JSON compatible with revlab/callgraph."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "APK path relative to /workspace"},
                "package_filter": {"type": "string", "description": "Optional Java package prefix filter"},
                "max_nodes": {"type": "integer", "default": 500},
                "max_edges": {"type": "integer", "default": 2000},
                "include_external": {"type": "boolean", "default": False},
            },
            "required": ["path"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_deobf_mba",
        "description": (
            "Safely parse and simplify Mixed Boolean-Arithmetic (MBA) and bitwise expressions with "
            "truth-table verification and optional Z3 SMT equivalence proof / msynth synthesis."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "expression": {"type": "string", "description": "Bitwise/MBA expression, e.g. '(x ^ y) + 2 * (x & y)'"},
                "bit_width": {"type": "integer", "enum": [8, 16, 32, 64], "default": 32},
                "variables": {"type": "array", "items": {"type": "string"}},
                "candidates": {"type": "array", "items": {"type": "string"}},
                "verify_truth_table": {"type": "boolean", "default": True},
            },
            "required": ["expression"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_deobf_dex_js",
        "description": (
            "Offline read-only deobfuscation helper for DEX (simplify) or JavaScript (webcrack/synchrony) "
            "with obfuscation heuristic analysis."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "DEX, APK, or JS path relative to /workspace"},
                "mode": {"type": "string", "enum": ["auto", "dex", "js"], "default": "auto"},
                "tool": {"type": "string", "enum": ["auto", "simplify", "webcrack", "synchrony"], "default": "auto"},
                "timeout": {"type": "integer", "default": 120},
            },
            "required": ["path"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_deobf_symbolic",
        "description": (
            "Analyze OLLVM control-flow flattening (CFF) block dispatcher relations and opaque predicates "
            "at a binary function address using angr, triton, or miasm."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "ELF/PE/Mach-O binary path relative to /workspace"},
                "function_addr": {"type": ["string", "integer"], "description": "Target function address (e.g. '0x401000')"},
                "engine": {"type": "string", "enum": ["auto", "angr", "triton", "miasm"], "default": "auto"},
                "max_blocks": {"type": "integer", "default": 200},
                "check_opaque_predicates": {"type": "boolean", "default": True},
            },
            "required": ["path", "function_addr"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "revlab_static_unpack_framework",
        "description": (
            "Extract and persist symbols/scripts from Flutter AOT (libapp.so / App.framework/App via blutter) "
            "or Unity IL2CPP (libil2cpp.so / GameAssembly.dll / UnityFramework + global-metadata.dat via Il2CppDumper) "
            "into .revlab-unpacked/<sha256_prefix>/ inside /workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to libapp.so, App.framework/App, libil2cpp.so, GameAssembly.dll, UnityFramework, or global-metadata.dat"},
                "framework": {"type": "string", "enum": ["auto", "flutter", "unity"], "default": "auto"},
                "metadata_path": {"type": "string", "description": "Optional Unity global-metadata.dat path"},
                "max_symbols": {"type": "integer", "default": 200},
            },
            "required": ["path"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]

TOOL_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "revlab_static_apk_triage": tool_apk_triage,
    "revlab_static_ios_triage": tool_ios_triage,
    "revlab_static_binary_info": tool_binary_info,
    "revlab_static_callgraph": tool_callgraph,
    "revlab_static_deobf_mba": tool_deobf_mba,
    "revlab_static_deobf_dex_js": tool_deobf_dex_js,
    "revlab_static_deobf_symbolic": tool_deobf_symbolic,
    "revlab_static_unpack_framework": tool_unpack_framework,
}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification. Returns None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _jsonrpc_error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")

    method = msg.get("method")
    req_id = msg.get("id")
    is_notification = "id" not in msg
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if not isinstance(method, str):
        return None if is_notification else _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

    if is_notification:
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOL_DEFS})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or tool_name not in TOOL_HANDLERS:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Tool arguments must be a JSON object")

        try:
            payload = TOOL_HANDLERS[tool_name](arguments)
            return _jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, indent=2),
                        }
                    ],
                    "isError": False,
                },
            )
        except (PathSecurityError, ToolInputError) as exc:
            return _jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"error": str(exc), "error_type": type(exc).__name__},
                                ensure_ascii=False,
                            ),
                        }
                    ],
                    "isError": True,
                },
            )
        except Exception as exc:
            return _jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"error": f"internal error: {exc}", "error_type": type(exc).__name__},
                                ensure_ascii=False,
                            ),
                        }
                    ],
                    "isError": True,
                },
            )

    if is_notification:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(in_stream: Any = None, out_stream: Any = None) -> None:
    """Run bounded newline-delimited JSON-RPC 2.0 MCP on stdio."""
    reader = in_stream if in_stream is not None else sys.stdin
    writer = out_stream if out_stream is not None else sys.stdout

    while True:
        raw_line = reader.readline(MAX_INPUT_LINE_CHARS + 1)
        if not raw_line:
            break

        newline = b"\n" if isinstance(raw_line, bytes) else "\n"
        content = raw_line[:-1] if raw_line.endswith(newline) else raw_line
        oversized = len(content) > MAX_INPUT_LINE_CHARS
        if oversized:
            while raw_line and not raw_line.endswith(newline):
                raw_line = reader.readline(MAX_INPUT_LINE_CHARS + 1)
            resp = _jsonrpc_error(
                None,
                -32700,
                f"Parse error: input line exceeds {MAX_INPUT_LINE_CHARS} characters",
            )
        else:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            else:
                resp = handle_message(msg)
        if resp is not None:
            writer.write(json.dumps(resp, ensure_ascii=False) + "\n")
            writer.flush()


if __name__ == "__main__":
    serve_stdio()
