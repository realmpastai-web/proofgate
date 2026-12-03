"""Tests for ProofGate v0.2.0 SARIF v2.1.0 export and default CLI ergonomics."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from proofgate import __version__
from proofgate.cli import main as cli_main
from proofgate.gates import run_check
from proofgate.sarif import SARIF_SCHEMA, SARIF_VERSION, render_sarif, write_sarif


class SarifExportTest(unittest.TestCase):
    def test_certified_run_emits_zero_error_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text("VALUE = 42\n", encoding="utf-8")
            cfg = root / "proofgate.json"
            cfg.write_text(
                json.dumps(
                    {
                        "gates": [{"id": "leaks", "type": "leak_guard", "paths": ["clean.py"]}],
                        "seal_paths": ["clean.py"],
                    }
                ),
                encoding="utf-8",
            )
            result = run_check(cfg)
            self.assertEqual(result["status"], "CERTIFIED")
            sarif = render_sarif(result)
            self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
            self.assertEqual(sarif["version"], SARIF_VERSION)
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "ProofGate")
            self.assertEqual(run["tool"]["driver"]["version"], __version__)
            self.assertEqual(run["results"], [])
            self.assertEqual(run["properties"]["status"], "CERTIFIED")
            self.assertEqual(run["properties"]["sealed_file_count"], 1)
            self.assertEqual(run["properties"]["receipt_sha256"], result["receipt_sha256"])

    def test_leak_guard_sarif_pins_file_line_and_redacts_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_secret = "sk-liveSecretToken1234567890ABCD"
            (root / "bad.py").write_text(f"# header\nTOKEN = '{fake_secret}'\n", encoding="utf-8")
            cfg = root / "proofgate.json"
            cfg.write_text(
                json.dumps(
                    {
                        "gates": [{"id": "secret-scan", "type": "leak_guard", "paths": ["bad.py"]}],
                        "seal_paths": [],
                    }
                ),
                encoding="utf-8",
            )
            result = run_check(cfg)
            self.assertEqual(result["status"], "BLOCKED")
            sarif = render_sarif(result)
            serialized = json.dumps(sarif)
            self.assertNotIn(fake_secret, serialized)
            findings = sarif["runs"][0]["results"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["ruleId"], "proofgate/leak_guard")
            self.assertEqual(findings[0]["level"], "error")
            loc = findings[0]["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"], "bad.py")
            self.assertEqual(loc["region"]["startLine"], 2)

    def test_diff_scope_and_command_sarif_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "proofgate.json"
            cfg.write_text(
                json.dumps(
                    {
                        "gates": [
                            {
                                "id": "scope-guard",
                                "type": "diff_scope",
                                "files": [".github/workflows/release.yml", "src/ok.py"],
                                "forbidden_paths": [".github/workflows/"],
                            },
                            {
                                "id": "unit-fail",
                                "type": "command",
                                "command": ["python3", "-c", "import sys; sys.exit(2)"],
                            },
                        ],
                        "seal_paths": [],
                    }
                ),
                encoding="utf-8",
            )
            result = run_check(cfg)
            self.assertEqual(result["status"], "BLOCKED")
            sarif_out = root / "reports" / "proofgate.sarif"
            written = write_sarif(result, sarif_out)
            self.assertTrue(written.is_file())
            loaded = json.loads(written.read_text(encoding="utf-8"))
            results = loaded["runs"][0]["results"]
            by_rule = {item["ruleId"]: item for item in results}
            self.assertIn("proofgate/diff_scope", by_rule)
            self.assertIn("proofgate/command", by_rule)
            self.assertEqual(
                by_rule["proofgate/diff_scope"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                ".github/workflows/release.yml",
            )

    def test_cli_default_config_and_sarif_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.txt").write_text("clean\n", encoding="utf-8")
            (root / "proofgate.json").write_text(
                json.dumps(
                    {
                        "gates": [{"id": "leaks", "type": "leak_guard", "paths": ["ok.txt"]}],
                        "seal_paths": ["ok.txt"],
                    }
                ),
                encoding="utf-8",
            )
            sarif_file = root / "out.sarif"
            receipt_file = root / "receipt.json"
            prev = os.getcwd()
            try:
                os.chdir(root)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    code = cli_main(["check", "--receipt", str(receipt_file), "--sarif", str(sarif_file)])
            finally:
                os.chdir(prev)
            self.assertEqual(code, 0)
            self.assertTrue(receipt_file.is_file())
            self.assertTrue(sarif_file.is_file())
            sarif_doc = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(sarif_doc["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
