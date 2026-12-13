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
from pathlib import Path


SERVER_PATH = Path(__file__).with_name("server.py")
SPEC = importlib.util.spec_from_file_location("revlab_static_server", SERVER_PATH)
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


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


if __name__ == "__main__":
    unittest.main()
