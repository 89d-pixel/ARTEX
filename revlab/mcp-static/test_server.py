import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path


SERVER_PATH = Path(__file__).with_name("server.py")
SPEC = importlib.util.spec_from_file_location("revlab_static_server", SERVER_PATH)
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)

UNICORN_RUNNER_PATH = Path(__file__).resolve().parents[1] / "hostd" / "assets" / "unicorn_runner.py"
UNICORN_SPEC = importlib.util.spec_from_file_location("revlab_unicorn_runner", UNICORN_RUNNER_PATH)
unicorn_runner = importlib.util.module_from_spec(UNICORN_SPEC)
UNICORN_SPEC.loader.exec_module(unicorn_runner)
HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


class RevlabStaticServerTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        self.old_workspace = os.environ.get("REVLAB_STATIC_WORKSPACE")
        os.environ["REVLAB_STATIC_WORKSPACE"] = str(self.workspace)

    def tearDown(self):
        if self.old_workspace is None:
            os.environ.pop("REVLAB_STATIC_WORKSPACE", None)
        else:
            os.environ["REVLAB_STATIC_WORKSPACE"] = self.old_workspace
        self.temp_dir.cleanup()

    def call_tool(self, name, arguments, request_id=1):
        response = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        self.assertEqual(response["jsonrpc"], "2.0")
        self.assertEqual(response["id"], request_id)
        result = response["result"]
        payload = json.loads(result["content"][0]["text"])
        return result, payload

    def test_json_rpc_stdio_round_trip(self):
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {
                    "protocolVersion": server.PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "unittest", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": "tools", "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "revlab_static_deobf_mba",
                    "arguments": {
                        "expression": "(x ^ y) + 2 * (x & y)",
                        "bit_width": 32,
                    },
                },
            },
        ]
        env = os.environ.copy()
        env["REVLAB_STATIC_WORKSPACE"] = str(self.workspace)
        proc = subprocess.run(
            [sys.executable, str(SERVER_PATH)],
            input="".join(json.dumps(request) + "\n" for request in requests),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(len(responses), 3, proc.stdout)

        initialized = responses[0]
        self.assertEqual(initialized["id"], 10)
        self.assertEqual(
            initialized["result"]["protocolVersion"], server.PROTOCOL_VERSION
        )
        self.assertEqual(
            initialized["result"]["serverInfo"]["name"], server.SERVER_NAME
        )

        listed = responses[1]
        self.assertEqual(listed["id"], "tools")
        tools = listed["result"]["tools"]
        self.assertEqual(len(tools), 8)
        self.assertEqual(
            {tool["name"] for tool in tools}, set(server.TOOL_HANDLERS)
        )
        self.assertTrue(
            all(tool["annotations"]["readOnlyHint"] for tool in tools)
        )

        called = responses[2]
        self.assertEqual(called["id"], 12)
        self.assertFalse(called["result"]["isError"])
        payload = json.loads(called["result"]["content"][0]["text"])
        self.assertEqual(payload["simplified"], "x + y")

    def test_known_method_notification_has_no_response(self):
        for method in ("initialize", "ping", "tools/list"):
            with self.subTest(method=method):
                self.assertIsNone(
                    server.handle_message({"jsonrpc": "2.0", "method": method})
                )

    def test_path_traversal_absolute_path_and_symlink_are_blocked(self):
        outside = self.base / "outside.bin"
        outside.write_bytes(b"outside")
        link = self.workspace / "escape.bin"
        link.symlink_to(outside)

        for raw_path in ("../outside.bin", str(outside), str(link)):
            with self.subTest(path=raw_path):
                with self.assertRaises(server.PathSecurityError):
                    server.resolve_workspace_path(raw_path)

        result, payload = self.call_tool(
            "revlab_static_binary_info", {"path": "../outside.bin"}
        )
        self.assertTrue(result["isError"])
        self.assertEqual(payload["error_type"], "PathSecurityError")

    def test_synthetic_apk_triage(self):
        apk = self.workspace / "sample.apk"
        secret = "AKIAIOSFODNN7EXAMPLE"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("AndroidManifest.xml", "<manifest package='sample'/>")
            archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
            archive.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF packed")
            archive.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF flutter")
            archive.writestr("lib/armeabi-v7a/libapp.so", b"\x7fELF dart")
            archive.writestr("META-INF/CERT.RSA", b"signature")
            archive.writestr(
                "assets/config.json",
                json.dumps(
                    {"endpoint": "https://api.example.test/v1", "key": secret}
                ),
            )

        result, payload = self.call_tool(
            "revlab_static_apk_triage",
            {"path": "sample.apk", "run_external_tools": False},
        )
        self.assertFalse(result["isError"])
        self.assertEqual(payload["kind"], "apk")
        self.assertEqual(payload["abis"], ["arm64-v8a", "armeabi-v7a"])
        self.assertEqual(payload["dex_files"][0]["name"], "classes.dex")
        self.assertEqual(payload["frameworks"], ["Flutter"])
        self.assertIn("Qihoo 360 Jiagu", payload["packer_heuristics"])
        self.assertEqual(payload["signing_files"], ["META-INF/CERT.RSA"])
        self.assertIn("https://api.example.test/v1", payload["indicators"]["urls"])
        self.assertNotIn(secret, json.dumps(payload["indicators"]["secrets"]))

    def test_synthetic_dex_triage(self):
        (self.workspace / "classes.dex").write_bytes(
            b"dex\n039\x00" + b"\x00" * 64
        )
        result, payload = self.call_tool(
            "revlab_static_apk_triage",
            {"path": "classes.dex", "run_external_tools": False},
        )
        self.assertFalse(result["isError"])
        self.assertEqual(payload["kind"], "dex")
        self.assertEqual(payload["dex_version"], "039")

    def test_binary_crypto_constants_and_vmp_section(self):
        section_data = server.AES_SBOX_PREFIX + bytes(range(256)) * 8
        shstrtab = b"\x00.vmp0\x00.shstrtab\x00"
        section_offset = 64 + 3 * 64
        shstrtab_offset = section_offset + len(section_data)
        ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
        header = struct.pack(
            "<16sHHIQQQIHHHHHH",
            ident,
            3,
            62,
            1,
            0,
            0,
            64,
            0,
            64,
            56,
            0,
            64,
            3,
            2,
        )
        null_section = bytes(64)
        vmp_section = struct.pack(
            "<IIQQQQIIQQ", 1, 1, 6, 0, section_offset, len(section_data), 0, 0, 16, 0
        )
        shstrtab_section = struct.pack(
            "<IIQQQQIIQQ", 7, 3, 0, 0, shstrtab_offset, len(shstrtab), 0, 0, 1, 0
        )
        binary = self.workspace / "protected.so"
        binary.write_bytes(
            header
            + null_section
            + vmp_section
            + shstrtab_section
            + section_data
            + shstrtab
        )

        result, payload = self.call_tool(
            "revlab_static_binary_info", {"path": "protected.so"}
        )
        self.assertFalse(result["isError"])
        self.assertEqual(payload["binary"]["format"], "ELF")
        self.assertEqual(payload["binary"]["arch"], "x86_64")
        self.assertIn(
            "AES_SBOX",
            {item["algorithm"] for item in payload["crypto_constants"]},
        )
        self.assertIn(
            "RC4_IDENTITY_SBOX",
            {item["algorithm"] for item in payload["crypto_constants"]},
        )
        self.assertIn(
            ("section_name", ".vmp0", "VMProtect"),
            {
                (item["kind"], item["section"], item["detector"])
                for item in payload["obfuscation_indicators"]
                if item["kind"] == "section_name"
            },
        )

    def test_mba_simplification_truth_table_and_rejected_syntax(self):
        result, payload = self.call_tool(
            "revlab_static_deobf_mba",
            {
                "expression": "(x ^ y) + 2 * (x & y)",
                "bit_width": 8,
                "verify_truth_table": True,
            },
        )
        self.assertFalse(result["isError"])
        self.assertEqual(payload["simplified"], "x + y")
        self.assertIn("x + y", payload["candidate_matches"])
        self.assertEqual(len(payload["truth_table_1bit"]), 4)
        self.assertGreater(payload["test_vector_count"], 64)

        result, payload = self.call_tool(
            "revlab_static_deobf_mba",
            {"expression": "__import__('os').system('id')"},
        )
        self.assertTrue(result["isError"])
        self.assertEqual(payload["error_type"], "ToolInputError")

    def test_stdio_malformed_json_recovers_for_next_request(self):
        output = io.StringIO()
        ping = '{"jsonrpc":"2.0","id":"after-error","method":"ping"}\n'
        server.serve_stdio(io.StringIO('{"jsonrpc":\n' + ping), output)

        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["id"], "after-error")
        self.assertEqual(responses[1]["result"], {})

    def test_stdio_invalid_utf8_recovers_for_next_request(self):
        output = io.StringIO()
        ping = b'{"jsonrpc":"2.0","id":"after-utf8","method":"ping"}\n'
        server.serve_stdio(io.BytesIO(b'\xff\n' + ping), output)

        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["id"], "after-utf8")

    def test_stdio_oversized_line_is_bounded_and_drained(self):
        output = io.StringIO()
        ping = '{"jsonrpc":"2.0","id":"after-large","method":"ping"}'
        oversized = "x" * (server.MAX_INPUT_LINE_CHARS + 1)
        server.serve_stdio(io.StringIO(oversized + "\n" + ping + "\n"), output)

        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertIn("exceeds", responses[0]["error"]["message"])
        self.assertEqual(responses[1]["id"], "after-large")

    def test_stdio_accepts_line_at_configured_boundary(self):
        output = io.StringIO()
        ping = '{"jsonrpc":"2.0","id":"boundary","method":"ping"}'
        request = " " * (server.MAX_INPUT_LINE_CHARS - len(ping)) + ping
        server.serve_stdio(io.StringIO(request + "\n"), output)

        response = json.loads(output.getvalue())
        self.assertEqual(response["id"], "boundary")
        self.assertEqual(response["result"], {})

    def test_external_output_is_bounded(self):
        result = server.run_external(
            [
                sys.executable,
                "-c",
                "import sys; print('o' * 70000); print('e' * 17000, file=sys.stderr)",
            ],
            timeout=10,
        )
        self.assertTrue(result["available"])
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["stdout"]), server.MAX_STDOUT_BYTES)
        self.assertEqual(len(result["stderr"]), server.MAX_STDERR_BYTES)

    def test_external_timeout_returns_structured_error(self):
        result = server.run_external(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=1,
        )
        self.assertTrue(result["available"])
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["timeout_seconds"], 1)
        self.assertIn("timed out", result["error"])
        self.assertIsNotNone(result["returncode"])

    def test_null_int_arguments_and_unimplemented_symbolic_engines(self):
        sample = self.workspace / "dummy.bin"
        sample.write_bytes(b"\x7fELF" + b"\x00" * 64)

        result, payload = self.call_tool(
            "revlab_static_binary_info",
            {"path": "dummy.bin", "max_symbols": None, "scan_crypto": None},
        )
        self.assertFalse(result["isError"])
        self.assertEqual(payload["path"], "dummy.bin")

        result, payload = self.call_tool(
            "revlab_static_deobf_symbolic",
            {
                "path": "dummy.bin",
                "function_addr": "0x1000",
                "engine": "miasm",
                "max_blocks": None,
            },
        )
        self.assertFalse(result["isError"])
        self.assertFalse(payload["available"])
        self.assertFalse(payload["implemented"])
        self.assertIn("not yet implemented", payload["error"])
        self.assertFalse(payload["engines"]["miasm"]["implemented"])
        self.assertFalse(payload["engines"]["triton"]["implemented"])
        self.assertTrue(payload["engines"]["angr"]["implemented"])

    def test_zip_member_bounded_streaming_limit(self):
        zpath = self.workspace / "bounded.zip"
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("big.txt", b"A" * 50000)
        with zipfile.ZipFile(zpath, "r") as zf:
            data, truncated = server.read_zip_member_bounded(zf, "big.txt", 1024)
        self.assertTrue(truncated)
        self.assertEqual(len(data), 1024)

    def test_expanded_crypto_constants_mapped_to_section_and_va(self):
        # Build a synthetic ELF64 with .rodata at VA 0x402000 containing TEA delta, SM3 IV,
        # SHA-512 IV, SHA-1 IV, MD5 sine prefix, validated Zlib stream, and Gzip header.
        zlib_blob = zlib.compress(b"ARTEX RevLab compressed payload 1234567890")
        gzip_blob = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03hello"
        rodata = (
            b"\x00" * 16
            + server.TEA_DELTA_LE
            + b"\x00" * 12
            + server.SM3_IV_BE
            + server.SHA512_IV_BE
            + server.SHA1_IV_LE
            + server.MD5_SINE_LE
            + zlib_blob
            + gzip_blob
        )
        shstrtab = b"\x00.rodata\x00.shstrtab\x00"
        rodata_offset = 64 + 3 * 64
        rodata_va = 0x402000
        shstrtab_offset = rodata_offset + len(rodata)
        ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
        header = struct.pack(
            "<16sHHIQQQIHHHHHH",
            ident, 3, 62, 1, 0, 0, 64, 0, 64, 56, 0, 64, 3, 2,
        )
        null_sec = bytes(64)
        rodata_sec = struct.pack(
            "<IIQQQQIIQQ", 1, 1, 2, rodata_va, rodata_offset, len(rodata), 0, 0, 16, 0
        )
        shstr_sec = struct.pack(
            "<IIQQQQIIQQ", 9, 3, 0, 0, shstrtab_offset, len(shstrtab), 0, 0, 1, 0
        )
        sample = self.workspace / "crypto_sample.so"
        sample.write_bytes(header + null_sec + rodata_sec + shstr_sec + rodata + shstrtab)

        result, payload = self.call_tool("revlab_static_binary_info", {"path": "crypto_sample.so"})
        self.assertFalse(result["isError"])
        by_algo = {item["algorithm"]: item for item in payload["crypto_constants"]}
        for expected in (
            "TEA_XTEA_XXTEA_DELTA_LE",
            "SM3_IV_BE",
            "SHA512_IV_BE",
            "SHA1_IV_LE",
            "MD5_SINE_TABLE_LE",
            "ZLIB_STREAM",
            "GZIP_HEADER",
        ):
            self.assertIn(expected, by_algo, f"missing {expected} in {list(by_algo)}")
            locs = by_algo[expected].get("locations") or []
            self.assertTrue(locs, f"missing locations for {expected}")
            self.assertEqual(locs[0]["section"], ".rodata")
            self.assertEqual(
                int(locs[0]["va"], 16),
                rodata_va + (int(locs[0]["file_offset"], 16) - rodata_offset),
            )

    def test_multiplatform_signature_registry_and_entropy_summary(self):
        blob = (
            b"UPX! "
            b"libsecmain "
            b"libexecmain.so "
            b"libjiagu "
            b"libshella "
            b"libnesec "
            b"Themida "
            b"DexProtector "
            b"Hikari "
            b"com.android.tools.r8 "
            b"GameAssembly "
            b"_kDartVmSnapshotData "
            b"libhermes "
            b"ELECTRON_RUN_AS_NODE "
            b"mscoree.dll "
            b"Go build ID: "
            b"rust_begin_unwind "
            b"libswiftCore "
            b"objc_msgSend "
            b"pyi-runtime-tmpdir "
        )
        sample = self.workspace / "multi_sigs.bin"
        sample.write_bytes(blob)

        result, payload = self.call_tool("revlab_static_binary_info", {"path": "multi_sigs.bin"})
        self.assertFalse(result["isError"])
        self.assertIn("section_entropy_summary", payload)
        packers = set(payload["detected_packers"])
        for p in ("UPX", "Bangcle/SecNeo", "Ijiami", "360 Jiagu", "Tencent Legu", "NetEase Yidun", "Themida/WinLicense", "DexProtector"):
            self.assertIn(p, packers)
        obfs = set(payload["detected_obfuscators"])
        self.assertIn("Hikari", obfs)
        self.assertIn("R8/ProGuard", obfs)
        runtimes = set(payload["detected_runtimes"])
        for rt in ("Unity IL2CPP", "Flutter Dart", "React Native Hermes", "Electron", ".NET CLR", "Go", "Rust", "Swift", "Objective-C", "PyInstaller"):
            self.assertIn(rt, runtimes)

    def test_unpack_framework_persistent_dir_and_platform_neutral_names(self):
        # 1. Auto-detect platform-neutral Unity & Flutter names
        game_asm = self.workspace / "GameAssembly.dll"
        game_asm.write_bytes(b"MZ" + b"\x00" * 64 + b"il2cpp_init")
        meta = self.workspace / "global-metadata.dat"
        meta.write_bytes(struct.pack("<II", server.UNITY_METADATA_MAGIC, 29) + b"\x00" * 32)

        ios_unity = self.workspace / "UnityFramework"
        ios_unity.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 32)
        ios_flutter_dir = self.workspace / "App.framework"
        ios_flutter_dir.mkdir()
        ios_flutter = ios_flutter_dir / "App"
        ios_flutter.write_bytes(b"\xcf\xfa\xed\xfe" + b"_kDartVmSnapshotInstructions")

        # Install fake Il2CppDumper & blutter scripts on PATH to verify persistent output!
        fake_bin = self.base / "fake_bin"
        fake_bin.mkdir()
        fake_il2cpp = fake_bin / "Il2CppDumper"
        fake_il2cpp.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            "out = pathlib.Path(sys.argv[3])\n"
            "(out / 'dump.cs').write_text('public class Signer {}')\n"
            "(out / 'script.json').write_text(json.dumps({'ScriptMethod': [{'Name': 'Signer$$Gen', 'Address': 4096}]}))\n",
            encoding="utf-8",
        )
        fake_il2cpp.chmod(0o755)
        fake_blutter = fake_bin / "blutter"
        fake_blutter.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            "out = pathlib.Path(sys.argv[2])\n"
            "out.mkdir(parents=True, exist_ok=True)\n"
            "(out / 'objs.txt').write_text('class Signer\\n')\n"
            "(out / 'ida_script').mkdir(exist_ok=True)\n"
            "(out / 'ida_script' / 'addNames.py').write_text('# addNames')\n",
            encoding="utf-8",
        )
        fake_blutter.chmod(0o755)

        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{fake_bin}{os.pathsep}{old_path}"
        try:
            res_u, pay_u = self.call_tool(
                "revlab_static_unpack_framework",
                {"path": "GameAssembly.dll", "metadata_path": "global-metadata.dat"},
            )
            self.assertFalse(res_u["isError"])
            self.assertEqual(pay_u["detected_framework"], "unity")
            self.assertTrue(pay_u["output_dir"].startswith(".revlab-unpacked/"))
            # Persisted files MUST still exist after tool returns!
            out_u = self.workspace / pay_u["output_dir"]
            self.assertTrue((out_u / "dump.cs").is_file())
            self.assertTrue((out_u / "script.json").is_file())
            self.assertTrue(any(p.endswith("dump.cs") for p in pay_u["persisted_artifacts"]))
            self.assertEqual(pay_u["symbols_sample"][0]["Name"], "Signer$$Gen")

            res_f, pay_f = self.call_tool(
                "revlab_static_unpack_framework",
                {"path": "App.framework/App"},
            )
            self.assertFalse(res_f["isError"])
            self.assertEqual(pay_f["detected_framework"], "flutter")
            out_f = self.workspace / pay_f["output_dir"]
            self.assertTrue((out_f / "objs.txt").is_file())
            self.assertTrue(any(p.endswith("objs.txt") for p in pay_f["persisted_artifacts"]))
            self.assertEqual(pay_f["symbols_sample"], ["class Signer"])

            # Verify UnityFramework auto-detection
            res_uf, pay_uf = self.call_tool(
                "revlab_static_unpack_framework",
                {"path": "UnityFramework"},
            )
            self.assertFalse(res_uf["isError"])
            self.assertEqual(pay_uf["detected_framework"], "unity")
        finally:
            os.environ["PATH"] = old_path


@unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
class UnicornRunnerTests(unittest.TestCase):
    def test_thumb_mode_and_mips_emulation(self):
        # Thumb: adds r0, r0, r1 (40 18); bx lr (70 47)
        res = unicorn_runner.emulate_snippet(
            bytes.fromhex("40187047"),
            arch="thumb",
            regs_in={"arg0": 19, "arg1": 23},
        )
        self.assertFalse(res["fault"], res)
        self.assertEqual(res["arch"], "thumb")
        self.assertEqual(res["return_value"], 42)

        # MIPSEL: addu $v0, $a0, $a1; jr $ra; nop
        res_el = unicorn_runner.emulate_snippet(
            bytes.fromhex("211085000800e00300000000"),
            arch="mipsel",
            regs_in={"arg0": 100, "arg1": 55},
        )
        self.assertFalse(res_el["fault"], res_el)
        self.assertEqual(res_el["return_value"], 155)

        # MIPS BE: addu $v0, $a0, $a1; jr $ra; nop
        res_be = unicorn_runner.emulate_snippet(
            bytes.fromhex("0085102103e0000800000000"),
            arch="mips",
            regs_in={"arg0": 7, "arg1": 8},
        )
        self.assertFalse(res_be["fault"], res_be)
        self.assertEqual(res_be["return_value"], 15)

    def test_win64_abi_registers_shadow_space_and_stack_spill(self):
        # mov rax, rcx; add rax, rdx; add rax, r8; add rax, r9; add rax, [rsp+0x28]; ret
        code = bytes.fromhex("4889c84801d04c01c04c01c84803442428c3")
        res = unicorn_runner.emulate_snippet(
            code,
            arch="x86_64",
            abi="win64",
            regs_in={"arg0": 10, "arg1": 20, "arg2": 30, "arg3": 40, "arg4": 5},
        )
        self.assertFalse(res["fault"], res)
        self.assertEqual(res["abi"], "win64")
        self.assertEqual(res["return_value"], 105)

    def test_elf64_segment_loader_maps_rodata_at_real_va(self):
        # .text @ 0x401000: mov eax, [rip + 0xffa] (reads 0x402000); ret
        code_seg = bytes.fromhex("8b05fa0f0000c3")
        rodata_seg = struct.pack("<I", 0xCAFEBABE)
        ehdr_sz, phdr_sz = 64, 56
        code_off, rodata_off = 0x1000, 0x2000
        ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            ident, 2, 62, 1, 0x401000, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, 2, 0, 0, 0,
        )
        ph1 = struct.pack("<IIQQQQQQ", 1, 5, code_off, 0x401000, 0x401000, len(code_seg), len(code_seg), 0x1000)
        ph2 = struct.pack("<IIQQQQQQ", 1, 4, rodata_off, 0x402000, 0x402000, len(rodata_seg), len(rodata_seg), 0x1000)
        blob = bytearray(0x2100)
        blob[0:64] = ehdr
        blob[64:120] = ph1
        blob[120:176] = ph2
        blob[code_off : code_off + len(code_seg)] = code_seg
        blob[rodata_off : rodata_off + len(rodata_seg)] = rodata_seg

        res = unicorn_runner.emulate_snippet(bytes(blob), arch="x86_64")
        self.assertFalse(res["fault"], res)
        self.assertEqual(res["loader_format"], "ELF")
        self.assertEqual(res["return_value"], 0xCAFEBABE)
        self.assertEqual(len(res["memory_layout"]["segments"]), 2)

    def test_libc_stubs_and_unmapped_fault_diagnostic(self):
        # Virtual heap + malloc + strlen stubs
        prog = bytearray(0x60)
        body = bytes.fromhex("48c7c720000000e834000000c60041c6400142c64002004889c7e831000000c3")
        prog[: len(body)] = body
        prog[0x40] = 0x90
        prog[0x50] = 0x90
        res = unicorn_runner.emulate_snippet(
            bytes(prog),
            arch="x86_64",
            libc_stubs={"malloc": 0x400040, "strlen": 0x400050},
        )
        self.assertFalse(res["fault"], res)
        self.assertEqual(res["return_value"], 2)
        self.assertEqual([c["func"] for c in res["libc_calls"]], ["malloc", "strlen"])

        # UC_HOOK_MEM_UNMAPPED diagnostic report
        fault_res = unicorn_runner.emulate_snippet(
            bytes.fromhex("488b07c3"),  # mov rax, [rdi]; ret
            arch="x86_64",
            regs_in={"rdi": 0xDEAD0000},
        )
        self.assertTrue(fault_res["fault"])
        diag = fault_res.get("fault_diagnostic")
        self.assertIsNotNone(diag)
        self.assertEqual(diag["access_type"], "READ_UNMAPPED")
        self.assertEqual(diag["fault_addr"], "0xdead0000")
        self.assertEqual(diag["pc"], "0x400000")


if __name__ == "__main__":
    unittest.main()
