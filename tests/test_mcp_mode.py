"""Tests for `specleash mcp` mode and the registry pack."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from specleash.mcp_mode import SpecLeashMcpServer  # noqa: E402


def call(server, name, arguments, request_id=1):
    response = server.handle({
        "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    return response["result"]


class McpModeTests(unittest.TestCase):
    def setUp(self):
        self.server = SpecLeashMcpServer()

    def test_initialize_and_tools_list(self):
        init = self.server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
        })["result"]
        self.assertEqual(init["serverInfo"]["name"], "specleash")
        tools = self.server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {},
        })["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            ["audit_spec", "generate_server", "verify_folder"],
        )
        by_name = {t["name"]: t for t in tools}
        self.assertTrue(by_name["audit_spec"]["annotations"]["readOnlyHint"])
        self.assertTrue(by_name["verify_folder"]["annotations"]["readOnlyHint"])
        self.assertFalse(by_name["generate_server"]["annotations"]["readOnlyHint"])
        self.assertFalse(by_name["generate_server"]["annotations"]["destructiveHint"])

    def test_discover_modern(self):
        result = self.server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {},
        })["result"]
        self.assertIn("2026-07-28", result["supportedVersions"])
        self.assertEqual(result["resultType"], "complete")

    def test_audit_messy_examples_taint_wrapped(self):
        for example in ("messy-api.json", "messy-graphql.graphql"):
            result = call(self.server, "audit_spec",
                          {"spec_path": str(ROOT / "examples" / example)})
            self.assertFalse(result["isError"], result)
            self.assertIn("<untrusted_spec_data", result["content"][0]["text"])
            summary = result["structuredContent"]
            self.assertGreater(summary["total_tools"], summary["enabled_by_default"])
            self.assertIn("destructive", summary["by_tier"])

    def test_generate_and_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pet-mcp"
            result = call(self.server, "generate_server", {
                "spec_path": str(ROOT / "examples" / "messy-api.json"),
                "out_dir": str(out),
                "base_url": "https://api.example.com",
                "auth_env_var": "MESSY_API_TOKEN",
            })
            self.assertFalse(result["isError"], result)
            summary = result["structuredContent"]
            self.assertEqual(summary["auth_env_var"], "MESSY_API_TOKEN")
            self.assertTrue((out / "server.py").is_file())
            config = json.loads((out / "specleash.config.json").read_text())
            self.assertEqual(config["auth"].get("env"), "MESSY_API_TOKEN")
            verified = call(self.server, "verify_folder", {"folder": str(out)})
            self.assertFalse(verified["isError"], verified)
            self.assertTrue(verified["structuredContent"]["ok"])

    def test_overwrite_refused_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "gen"
            args = {
                "spec_path": str(ROOT / "examples" / "messy-api.json"),
                "out_dir": str(out),
                "base_url": "https://api.example.com",
            }
            self.assertFalse(call(self.server, "generate_server", args)["isError"])
            refused = call(self.server, "generate_server", args)
            self.assertTrue(refused["isError"])
            self.assertIn("not empty", refused["content"][0]["text"])
            forced = call(self.server, "generate_server", {**args, "force": True})
            self.assertFalse(forced["isError"], forced)

    def test_dangerous_out_dirs_refused(self):
        for out_dir in ("/", str(Path.home()), "/etc/specleash-test", str(Path.cwd())):
            result = call(self.server, "generate_server", {
                "spec_path": str(ROOT / "examples" / "messy-api.json"),
                "out_dir": out_dir,
                "base_url": "https://api.example.com",
            })
            self.assertTrue(result["isError"], out_dir)
            self.assertIn("Refusing out_dir", result["content"][0]["text"])

    def test_secret_shaped_arguments_refused(self):
        cases = [
            {"spec_path": "x.json", "api_key": "whatever"},
            {"spec_url": "https://example.com/spec.json?x=Bearer abcdefghijklmnop1234"},
            {"spec_path": "x.json", "policy_path": "sk-abcdefghijklmnopqrstuv"},
        ]
        for args in cases:
            result = call(self.server, "audit_spec", args)
            self.assertTrue(result["isError"], args)
            self.assertIn("credential", result["content"][0]["text"].lower())

    def test_auth_env_var_must_be_a_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = call(self.server, "generate_server", {
                "spec_path": str(ROOT / "examples" / "messy-api.json"),
                "out_dir": str(Path(tmp) / "gen"),
                "base_url": "https://api.example.com",
                "auth_env_var": "not a name!",
            })
            self.assertTrue(result["isError"])
            self.assertIn("NAME", result["content"][0]["text"])

    def test_private_spec_url_refused(self):
        for url in (
            "https://127.0.0.1/spec.json",
            "https://192.168.1.10/spec.json",
            "https://localhost/spec.json",
            "http://example.com/spec.json",
            "https://user:pass@example.com/spec.json",
        ):
            result = call(self.server, "audit_spec", {"spec_url": url})
            self.assertTrue(result["isError"], url)

    def test_unknown_tool_and_args_rejected(self):
        result = call(self.server, "delete_everything", {})
        self.assertTrue(result["isError"])
        self.assertIn("Unknown tool", result["content"][0]["text"])
        result = call(self.server, "audit_spec",
                      {"spec_path": "x.json", "surprise": True})
        self.assertTrue(result["isError"])
        self.assertIn("Unknown argument", result["content"][0]["text"])
        result = call(self.server, "generate_server", {"spec_path": "x.json"})
        self.assertTrue(result["isError"])
        self.assertIn("out_dir", result["content"][0]["text"])

    def test_stdio_subprocess_protocol(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "audit_spec",
                        "arguments": {"spec_path": str(ROOT / "examples" / "messy-api.json")}}},
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "specleash", "mcp"],
            input="\n".join(json.dumps(r) for r in requests) + "\n",
            capture_output=True, text=True, cwd=ROOT, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3])
        self.assertEqual(len(responses[1]["result"]["tools"]), 3)
        self.assertFalse(responses[2]["result"]["isError"])


class RegistryPackTests(unittest.TestCase):
    def test_server_json_shape(self):
        data = json.loads((ROOT / "server.json").read_text())
        self.assertEqual(data["name"], "io.github.muditgauniyaal/specleash")
        self.assertLessEqual(len(data["description"]), 100)
        self.assertEqual(data["version"], "0.8.1")
        package = data["packages"][0]
        self.assertEqual(package["registryType"], "pypi")
        self.assertEqual(package["identifier"], "specleash")
        self.assertEqual(package["version"], "0.8.1")
        self.assertEqual(package["runtimeHint"], "uvx")
        self.assertEqual(package["transport"], {"type": "stdio"})
        self.assertEqual(
            package["packageArguments"],
            [{"type": "positional", "value": "mcp",
              "description": "Run SpecLeash itself as an MCP server over stdio."}],
        )

    def test_readme_ownership_marker(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn(
            "\n<!-- mcp-name: io.github.muditgauniyaal/specleash -->\n", readme
        )


if __name__ == "__main__":
    unittest.main()
