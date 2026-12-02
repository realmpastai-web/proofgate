"""Core ProofGate tests: config, four gates, receipts, CLI, and live MCP."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from proofgate.config import create_default_config, load_config
from proofgate.gates import run_check
from proofgate.receipt import render_markdown, verify_receipt


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _config(root: Path, gates: list, seal: list[str] | None = None) -> Path:
    payload = {
        "schema_version": "1.0",
        "root": ".",
        "gates": gates,
        "seal_paths": ["."] if seal is None else seal,
    }
    path = root / "proofgate.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class ConfigTests(unittest.TestCase):
    def test_load_config_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proofgate.json"
            path.write_text(json.dumps({"schema_version": "1.0", "gates": []}), encoding="utf-8")
            data = load_config(path)
            self.assertEqual(data["schema_version"], "1.0")
            self.assertEqual(data["gates"], [])

    def test_load_config_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            with self.assertRaises(FileNotFoundError):
                load_config(missing)
            bad = Path(tmp) / "bad.json"
            bad.write_text("[1, 2]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(bad)
            broken = Path(tmp) / "broken.json"
            broken.write_text("{", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(broken)

    def test_create_default_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = create_default_config(tmp, filename="starter.json")
            self.assertTrue(dest.is_file())
            data = load_config(dest)
            types = {gate["type"] for gate in data["gates"]}
            self.assertIn("leak_guard", types)
            self.assertIn("command", types)
            self.assertIsInstance(data["seal_paths"], list)


class GateTests(unittest.TestCase):
    def test_command_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "ok.txt", "hello\n")
            passing = _config(
                root,
                [{
                    "id": "echo",
                    "type": "command",
                    "command": ["python3", "-c", "print('hello')"],
                    "expected_exit": 0,
                    "stdout_contains": "hello",
                }],
                seal=["ok.txt"],
            )
            good = run_check(passing)
            self.assertEqual(good["status"], "CERTIFIED")
            self.assertTrue(good["passed"])
            failing = _config(
                root,
                [{
                    "id": "boom",
                    "type": "command",
                    "command": ["python3", "-c", "import sys; sys.exit(3)"],
                    "expected_exit": 0,
                }],
                seal=["ok.txt"],
            )
            bad = run_check(failing)
            self.assertEqual(bad["status"], "BLOCKED")
            self.assertIn("exit 3", bad["gates"][0]["summary"])

    def test_json_metric_threshold_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "marker.txt", "x\n")
            metric_pass = {
                "id": "score",
                "type": "command",
                "command": ["python3", "-c", "print('{\"accuracy\": 0.91}')"],
                "json_metric": {"metric_key": "accuracy", "min_value": 0.8, "max_value": 1.0},
            }
            good = run_check(_config(root, [metric_pass], seal=["marker.txt"]))
            self.assertEqual(good["status"], "CERTIFIED")
            metric_fail = dict(metric_pass)
            metric_fail["json_metric"] = {"metric_key": "accuracy", "min_value": 0.95}
            bad = run_check(_config(root, [metric_fail], seal=["marker.txt"]))
            self.assertEqual(bad["status"], "BLOCKED")
            self.assertIn("below min", bad["gates"][0]["summary"])

    def test_json_artifact_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "report.json", json.dumps({"score": 10, "name": "run", "nested": {"ok": True}}))
            spec = {
                "id": "artifact",
                "type": "json_artifact",
                "path": "report.json",
                "required_keys": ["score", "nested.ok"],
                "numeric_bounds": {"score": {"min": 1, "max": 10}},
                "non_empty_keys": ["name"],
            }
            good = run_check(_config(root, [spec], seal=["report.json"]))
            self.assertEqual(good["status"], "CERTIFIED")
            _write(root / "report.json", json.dumps({"score": 0, "name": ""}))
            bad = run_check(_config(root, [spec], seal=["report.json"]))
            self.assertEqual(bad["status"], "BLOCKED")
            self.assertFalse(bad["gates"][0]["passed"])

    def test_json_artifact_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "keep.txt", "a\n")
            spec = {"id": "missing", "type": "json_artifact", "path": "nope.json", "required_keys": ["a"]}
            result = run_check(_config(root, [spec], seal=["keep.txt"]))
            self.assertEqual(result["status"], "BLOCKED")
            self.assertIn("missing", result["gates"][0]["summary"])

    def test_leak_guard_redacts_builtin_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = "sk-" + ("A" * 24)
            _write(root / "notes.txt", f"token = {secret}\n")
            spec = {"id": "leaks", "type": "leak_guard", "paths": ["."]}
            result = run_check(_config(root, [spec], seal=["notes.txt"]))
            self.assertEqual(result["status"], "BLOCKED")
            matches = result["gates"][0]["details"]["matches"]
            self.assertGreaterEqual(len(matches), 1)
            excerpt = matches[0]["excerpt"]
            self.assertNotIn(secret, excerpt)
            self.assertIn("[REDACTED]", excerpt)
            self.assertNotIn(secret, json.dumps(result))

    def test_leak_guard_custom_pattern_and_clean_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "clean.txt", "nothing to see\n")
            clean = run_check(_config(
                root,
                [{"id": "leaks", "type": "leak_guard", "paths": ["."], "globs": ["clean.txt"], "forbidden_patterns": ["SUPERSECRET"]}],
                seal=["clean.txt"],
            ))
            self.assertEqual(clean["status"], "CERTIFIED")
            _write(root / "clean.txt", "marker SUPERSECRET-TOKEN here\n")
            dirty = run_check(_config(
                root,
                [{"id": "leaks", "type": "leak_guard", "paths": ["."], "globs": ["clean.txt"], "forbidden_patterns": ["SUPERSECRET"]}],
                seal=["clean.txt"],
            ))
            self.assertEqual(dirty["status"], "BLOCKED")
            excerpt = dirty["gates"][0]["details"]["matches"][0]["excerpt"]
            self.assertNotIn("SUPERSECRET", excerpt)
            self.assertEqual(dirty["gates"][0]["details"]["matches"][0]["pattern"], "custom_0")

    def test_diff_scope_max_files_and_forbidden_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", "a\n")
            wide = {
                "id": "scope",
                "type": "diff_scope",
                "files": ["src/app.py", "src/util.py", "README.md"],
                "max_files": 2,
            }
            over = run_check(_config(root, [wide], seal=["a.txt"]))
            self.assertEqual(over["status"], "BLOCKED")
            self.assertIn("max_files", over["gates"][0]["summary"])
            forbidden = {
                "id": "scope",
                "type": "diff_scope",
                "files": ["src/app.py", "secrets/keys.env"],
                "max_files": 10,
                "forbidden_paths": ["secrets/"],
            }
            blocked = run_check(_config(root, [forbidden], seal=["a.txt"]))
            self.assertEqual(blocked["status"], "BLOCKED")
            self.assertIn("secrets/keys.env", blocked["gates"][0]["details"]["forbidden_hits"])
            ok = {
                "id": "scope",
                "type": "diff_scope",
                "files": ["src/app.py"],
                "max_files": 3,
                "forbidden_paths": ["secrets/"],
            }
            good = run_check(_config(root, [ok], seal=["a.txt"]))
            self.assertEqual(good["status"], "CERTIFIED")

    def test_unknown_gate_type_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", "a\n")
            result = run_check(_config(
                root,
                [{"id": "mystery", "type": "not_a_real_gate"}],
                seal=["a.txt"],
            ))
            self.assertEqual(result["status"], "BLOCKED")
            self.assertFalse(result["passed"])
            self.assertEqual(result["gates"][0]["details"].get("reason"), "unknown_type")
            self.assertIn("unknown gate type", result["gates"][0]["summary"])

    def test_empty_gate_list_certifies_when_seal_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", "a\n")
            result = run_check(_config(root, [], seal=["a.txt"]))
            self.assertEqual(result["status"], "CERTIFIED")
            self.assertTrue(result["receipt_sha256"])
            self.assertEqual(len(result["receipt_sha256"]), 64)


class ReceiptTests(unittest.TestCase):
    def _certified_receipt(self, root: Path) -> tuple[Path, dict]:
        _write(root / "sealed.txt", "original-bytes\n")
        config = _config(
            root,
            [{
                "id": "ok",
                "type": "command",
                "command": ["python3", "-c", "print('ok')"],
                "stdout_contains": "ok",
            }],
            seal=["sealed.txt"],
        )
        receipt = root / "receipt.json"
        result = run_check(config, receipt_path=receipt)
        self.assertEqual(result["status"], "CERTIFIED")
        return receipt, result

    def test_verify_clean_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt, _result = self._certified_receipt(Path(tmp))
            report = verify_receipt(receipt, base_dir=tmp)
            self.assertTrue(report["valid"])
            self.assertTrue(report["code_untweaked"])
            self.assertEqual(report["errors"], [])
            self.assertGreaterEqual(report["checked_files"], 1)

    def test_one_byte_sealed_file_fails_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt, _result = self._certified_receipt(root)
            target = root / "sealed.txt"
            raw = bytearray(target.read_bytes())
            raw[0] = (raw[0] + 1) % 256
            target.write_bytes(bytes(raw))
            report = verify_receipt(receipt, base_dir=root)
            self.assertFalse(report["valid"] and report["code_untweaked"])
            self.assertFalse(report["code_untweaked"])
            self.assertTrue(any("hash mismatch" in item for item in report["errors"]))

    def test_one_byte_receipt_json_fails_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt, result = self._certified_receipt(root)
            raw = bytearray(receipt.read_bytes())
            digest = result["receipt_sha256"]
            index = raw.find(digest.encode("ascii"))
            self.assertGreaterEqual(index, 0)
            raw[index] = ord("a") if raw[index] != ord("a") else ord("b")
            receipt.write_bytes(bytes(raw))
            report = verify_receipt(receipt, base_dir=root)
            self.assertFalse(report["valid"])
            self.assertTrue(any("receipt_sha256" in item for item in report["errors"]))

    def test_render_markdown_table(self):
        result = {
            "status": "CERTIFIED",
            "receipt_sha256": "ab" * 32,
            "gates": [
                {
                    "id": "py|compile",
                    "type": "command",
                    "passed": True,
                    "duration_ms": 4,
                    "summary": "exit 0",
                },
                {
                    "id": "leaks",
                    "type": "leak_guard",
                    "passed": False,
                    "duration_ms": 2,
                    "summary": "line\nwith pipe |",
                },
            ],
        }
        text = render_markdown(result)
        self.assertIn("## ProofGate receipt", text)
        self.assertIn("**Status:** CERTIFIED", text)
        self.assertIn("py\\|compile", text)
        self.assertIn("| PASS |", text)
        self.assertIn("| FAIL |", text)
        self.assertNotIn("line\nwith", text)
        self.assertIn("line with pipe \\|", text)


class CliTests(unittest.TestCase):
    def test_cli_check_exit_codes(self):
        from proofgate.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", "a\n")
            good_cfg = _config(
                root,
                [{"id": "ok", "type": "command", "command": ["python3", "-c", "print(1)"]}],
                seal=["a.txt"],
            )
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                code = main(["check", "--config", str(good_cfg), "--receipt", str(root / "r.json")])
            self.assertEqual(code, 0)
            self.assertTrue((root / "r.json").is_file())
            bad_cfg = _config(
                root,
                [{"id": "nope", "type": "command", "command": ["python3", "-c", "import sys; sys.exit(2)"]}],
                seal=["a.txt"],
            )
            with patch("sys.stdout", io.StringIO()):
                blocked = main(["check", "--config", str(bad_cfg)])
            self.assertEqual(blocked, 1)

    def test_cli_verify_exit_codes(self):
        from proofgate.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "a.txt", "alpha\n")
            cfg = _config(
                root,
                [{"id": "ok", "type": "command", "command": ["python3", "-c", "print('z')"], "stdout_contains": "z"}],
                seal=["a.txt"],
            )
            receipt = root / "r.json"
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(main(["check", "--config", str(cfg), "--receipt", str(receipt)]), 0)
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(main(["verify", str(receipt), "--base-dir", str(root)]), 0)
            blob = bytearray((root / "a.txt").read_bytes())
            blob[-2] = blob[-2] ^ 0x01
            (root / "a.txt").write_bytes(bytes(blob))
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(main(["verify", str(receipt), "--base-dir", str(root)]), 1)

    def test_cli_init_and_markdown(self):
        from proofgate.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                code = main(["init", "--target", str(root), "--filename", "pg.json"])
            self.assertEqual(code, 0)
            self.assertTrue((root / "pg.json").is_file())
            _write(root / "a.txt", "a\n")
            cfg = _config(
                root,
                [{"id": "ok", "type": "command", "command": ["python3", "-c", "print('m')"]}],
                seal=["a.txt"],
            )
            md = io.StringIO()
            with patch("sys.stdout", md):
                self.assertEqual(main(["check", "--config", str(cfg), "--markdown"]), 0)
            self.assertIn("## ProofGate receipt", md.getvalue())
            self.assertIn("CERTIFIED", md.getvalue())

    def test_cli_mcp_lazy_import(self):
        import sys

        from proofgate.cli import main

        sys.modules.pop("proofgate.mcp_server", None)
        stdin = io.StringIO("")
        stdout = io.StringIO()
        with patch("sys.stdin", stdin), patch("sys.stdout", stdout):
            # Import happens inside the mcp subcommand, after the pop above.
            code = main(["mcp"])
        self.assertEqual(code, 0)
        self.assertIn("proofgate.mcp_server", sys.modules)


class McpLiveTests(unittest.TestCase):
    def test_live_mcp_check_and_verify(self):
        from proofgate.mcp_server import handle_request

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "app.py", "VALUE = 1\n")
            cfg = _config(
                root,
                [
                    {"id": "leaks", "type": "leak_guard", "paths": ["."]},
                    {
                        "id": "compile",
                        "type": "command",
                        "command": ["python3", "-m", "py_compile", "app.py"],
                    },
                ],
                seal=["app.py"],
            )
            receipt = root / "receipt.json"
            response = handle_request({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "proofgate_check",
                    "arguments": {"config_path": str(cfg), "receipt_path": str(receipt)},
                },
            })
            self.assertNotIn("error", response)
            body = json.loads(response["result"]["content"][0]["text"])
            self.assertEqual(body["status"], "CERTIFIED")
            self.assertFalse(response["result"]["isError"])
            self.assertTrue(receipt.is_file())
            verify = handle_request({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "proofgate_verify_receipt",
                    "arguments": {"receipt_path": str(receipt), "base_dir": str(root)},
                },
            })
            report = json.loads(verify["result"]["content"][0]["text"])
            self.assertTrue(report["valid"])
            self.assertTrue(report["code_untweaked"])
            self.assertFalse(verify["result"]["isError"])
            raw = bytearray((root / "app.py").read_bytes())
            raw[0] ^= 0x20
            (root / "app.py").write_bytes(bytes(raw))
            tampered = handle_request({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "proofgate_verify_receipt",
                    "arguments": {"receipt_path": str(receipt), "base_dir": str(root)},
                },
            })
            tampered_report = json.loads(tampered["result"]["content"][0]["text"])
            self.assertFalse(tampered_report["code_untweaked"])


if __name__ == "__main__":
    unittest.main()
