"""Deterministic tests for the ProofGate stdio MCP server."""

from __future__ import annotations

import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock


def _load_server():
    import proofgate.mcp_server as mcp_server

    return mcp_server


def _rpc(method: str, msg_id=1, params=None, include_id=True) -> dict:
    msg = {"jsonrpc": "2.0", "method": method}
    if include_id:
        msg["id"] = msg_id
    if params is not None:
        msg["params"] = params
    return msg


class McpProtocolTest(unittest.TestCase):
    def setUp(self):
        self.mcp = _load_server()

    def test_initialize(self):
        response = self.mcp.handle_request(_rpc("initialize", 7, {"protocolVersion": "2024-11-05"}))
        self.assertEqual(response["id"], 7)
        self.assertEqual(response["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(response["result"]["serverInfo"], {"name": "proofgate", "version": "0.2.0"})
        self.assertEqual(response["result"]["capabilities"], {"tools": {}})

    def test_ping(self):
        response = self.mcp.handle_request(_rpc("ping", "abc"))
        self.assertEqual(response["id"], "abc")
        self.assertEqual(response["result"], {})

    def test_notifications_initialized_returns_none(self):
        self.assertIsNone(
            self.mcp.handle_request(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        )
        self.assertIsNone(
            self.mcp.handle_request(
                {"jsonrpc": "2.0", "id": 1, "method": "notifications/initialized"}
            )
        )

    def test_tools_list_schemas(self):
        response = self.mcp.handle_request(_rpc("tools/list", 3))
        tools = response["result"]["tools"]
        names = [tool["name"] for tool in tools]
        self.assertEqual(
            names,
            ["proofgate_check", "proofgate_verify_receipt", "proofgate_init"],
        )
        by_name = {tool["name"]: tool for tool in tools}
        self.assertEqual(by_name["proofgate_check"]["inputSchema"]["required"], ["config_path"])
        self.assertIn("receipt_path", by_name["proofgate_check"]["inputSchema"]["properties"])
        self.assertEqual(
            by_name["proofgate_verify_receipt"]["inputSchema"]["required"],
            ["receipt_path"],
        )
        self.assertIn("base_dir", by_name["proofgate_verify_receipt"]["inputSchema"]["properties"])
        init_schema = by_name["proofgate_init"]["inputSchema"]
        self.assertEqual(init_schema["required"], ["target_dir"])
        self.assertEqual(init_schema["properties"]["filename"]["default"], "proofgate.json")
        self.assertEqual(init_schema["type"], "object")
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["additionalProperties"], False)
            self.assertTrue(tool["description"])

    def test_unknown_method(self):
        response = self.mcp.handle_request(_rpc("nope", 9))
        self.assertEqual(response["error"]["code"], -32601)

    def test_unknown_tool_fail_closed(self):
        response = self.mcp.handle_request(
            _rpc("tools/call", 4, {"name": "proofgate_drop_database", "arguments": {}})
        )
        result = response["result"]
        self.assertTrue(result["isError"])
        body = json.loads(result["content"][0]["text"])
        self.assertIn("unknown tool", body["error"])
        self.assertEqual(result["content"][0]["type"], "text")


class McpToolCallTest(unittest.TestCase):
    def setUp(self):
        self.mcp = _load_server()
        self._saved = {}

    def tearDown(self):
        for name, module in self._saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module

    def _install(self, name: str, **functions) -> types.ModuleType:
        self._saved[name] = sys.modules.get(name)
        module = types.ModuleType(name)
        for key, value in functions.items():
            setattr(module, key, value)
        sys.modules[name] = module
        parent, _, child = name.rpartition(".")
        if parent and parent in sys.modules:
            setattr(sys.modules[parent], child, module)
            self.addCleanup(lambda: delattr(sys.modules[parent], child) if hasattr(sys.modules[parent], child) else None)
        return module

    def _call(self, name: str, arguments: dict, msg_id=1):
        return self.mcp.handle_request(
            _rpc("tools/call", msg_id, {"name": name, "arguments": arguments})
        )

    def test_check_success_and_kwargs(self):
        run_check = MagicMock(return_value={"passed": True, "gates": 4})
        self._install("proofgate.gates", run_check=run_check)
        response = self._call(
            "proofgate_check",
            {"config_path": "proofgate.json", "receipt_path": "receipt.json"},
        )
        run_check.assert_called_once_with("proofgate.json", receipt_path="receipt.json")
        result = response["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(json.loads(result["content"][0]["text"])["passed"], True)

    def test_check_fail_closed_on_negative_result(self):
        run_check = MagicMock(return_value={"passed": False, "status": "failed"})
        self._install("proofgate.gates", run_check=run_check)
        response = self._call("proofgate_check", {"config_path": "proofgate.json"})
        run_check.assert_called_once_with("proofgate.json", receipt_path=None)
        self.assertTrue(response["result"]["isError"])

    def test_check_invalid_args_and_exception(self):
        run_check = MagicMock(side_effect=RuntimeError("disk full"))
        self._install("proofgate.gates", run_check=run_check)
        missing = self._call("proofgate_check", {})
        self.assertTrue(missing["result"]["isError"])
        self.assertIn("config_path", json.loads(missing["result"]["content"][0]["text"])["error"])
        run_check.assert_not_called()
        extra = self._call("proofgate_check", {"config_path": "a.json", "token": "nope"})
        self.assertTrue(extra["result"]["isError"])
        blank = self._call("proofgate_check", {"config_path": "  "})
        self.assertTrue(blank["result"]["isError"])
        boom = self._call("proofgate_check", {"config_path": "a.json"})
        self.assertTrue(boom["result"]["isError"])
        body = json.loads(boom["result"]["content"][0]["text"])
        self.assertEqual(body["exception"], "RuntimeError")
        self.assertEqual(body["message"], "disk full")

    def test_verify_receipt(self):
        verify_receipt = MagicMock(return_value={"verified": True, "sha256": "abc"})
        self._install("proofgate.receipt", verify_receipt=verify_receipt)
        response = self._call(
            "proofgate_verify_receipt",
            {"receipt_path": "receipt.json", "base_dir": "/work"},
        )
        verify_receipt.assert_called_once_with("receipt.json", base_dir="/work")
        self.assertFalse(response["result"]["isError"])
        tampered = MagicMock(return_value={"verified": False})
        sys.modules["proofgate.receipt"].verify_receipt = tampered
        bad = self._call("proofgate_verify_receipt", {"receipt_path": "receipt.json"})
        tampered.assert_called_once_with("receipt.json", base_dir=None)
        self.assertTrue(bad["result"]["isError"])

    def test_init_serializes_path(self):
        create_default_config = MagicMock(return_value=Path("/tmp/proj/proofgate.json"))
        self._install("proofgate.config", create_default_config=create_default_config)
        response = self._call("proofgate_init", {"target_dir": "/tmp/proj"})
        create_default_config.assert_called_once_with("/tmp/proj", filename="proofgate.json")
        body = json.loads(response["result"]["content"][0]["text"])
        self.assertEqual(body["config_path"], str(Path("/tmp/proj/proofgate.json")))
        self.assertFalse(response["result"]["isError"])
        named = self._call(
            "proofgate_init",
            {"target_dir": "/tmp/proj", "filename": "custom.json"},
            msg_id=2,
        )
        create_default_config.assert_called_with("/tmp/proj", filename="custom.json")
        self.assertFalse(named["result"]["isError"])

    def test_arguments_not_object(self):
        response = self.mcp.handle_request(
            _rpc("tools/call", 1, {"name": "proofgate_check", "arguments": ["nope"]})
        )
        self.assertTrue(response["result"]["isError"])


class ServeStdioTest(unittest.TestCase):
    def test_newline_delimited_round_trip(self):
        mcp = _load_server()
        messages = [
            _rpc("initialize", 1, {}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            "",
            _rpc("ping", 2),
            "not-json",
            _rpc("tools/list", 3),
        ]
        raw = "\n".join(json.dumps(item) if isinstance(item, dict) else item for item in messages) + "\n"
        inbound = io.StringIO(raw)
        outbound = io.StringIO()
        code = mcp.serve_stdio(inbound, outbound)
        self.assertEqual(code, 0)
        lines = [line for line in outbound.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 4)
        init_resp, ping_resp, parse_resp, list_resp = (json.loads(line) for line in lines)
        self.assertEqual(init_resp["id"], 1)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "proofgate")
        self.assertEqual(ping_resp["result"], {})
        self.assertEqual(parse_resp["error"]["code"], -32700)
        self.assertEqual(parse_resp["id"], None)
        self.assertEqual(len(list_resp["result"]["tools"]), 3)
        self.assertTrue(outbound.getvalue().endswith("\n"))


if __name__ == "__main__":
    unittest.main()
