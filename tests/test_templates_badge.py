"""Templates, starter-config wiring, and SVG badge tests. Stdlib only."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from proofgate.badge import render_badge_svg, write_badge_svg
from proofgate.config import DEFAULT_CONFIG, create_default_config, load_config
from proofgate.gates import run_check
from proofgate.templates import TEMPLATES, get_template, list_templates


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TemplateTests(unittest.TestCase):
    def test_list_templates_sorted_and_complete(self):
        names = list_templates()
        self.assertEqual(names, ["ai-eval", "ci-security", "default", "healthcare-hipaa"])
        self.assertEqual(names, sorted(TEMPLATES))

    def test_default_matches_default_config(self):
        self.assertEqual(get_template("default"), DEFAULT_CONFIG)
        types = [gate["type"] for gate in get_template("default")["gates"]]
        self.assertEqual(types, ["leak_guard", "command"])
        self.assertEqual(get_template("default")["seal_paths"], ["."])

    def test_ai_eval_shape(self):
        doc = get_template("ai-eval")
        by_type = {gate["type"]: gate for gate in doc["gates"]}
        self.assertEqual(set(by_type), {"leak_guard", "json_artifact", "diff_scope"})
        artifact = by_type["json_artifact"]
        self.assertEqual(artifact["path"], "eval_results.json")
        self.assertEqual(artifact["required_keys"], ["pass_rate", "cases"])
        self.assertEqual(artifact["numeric_bounds"]["pass_rate"], {"min": 0.95, "max": 1.0})
        scope = by_type["diff_scope"]
        self.assertEqual(scope["max_files"], 25)
        self.assertEqual(scope["forbidden_paths"], [".github/workflows/", ".env"])
        self.assertEqual(doc["seal_paths"], ["eval_results.json"])

    def test_healthcare_hipaa_patterns_and_scope(self):
        doc = get_template("healthcare-hipaa")
        by_type = {gate["type"]: gate for gate in doc["gates"]}
        patterns = by_type["leak_guard"]["forbidden_patterns"]
        self.assertEqual(len(patterns), 3)
        self.assertIn(r"\b\d{3}-\d{2}-\d{4}\b", patterns)
        self.assertTrue(any("MRN" in item for item in patterns))
        self.assertTrue(any("DOB" in item for item in patterns))
        self.assertEqual(
            by_type["diff_scope"]["forbidden_paths"],
            ["compliance/", ".github/workflows/"],
        )
        self.assertEqual(doc["seal_paths"], ["policies"])

    def test_ci_security_shape(self):
        doc = get_template("ci-security")
        by_type = {gate["type"]: gate for gate in doc["gates"]}
        self.assertEqual(set(by_type), {"leak_guard", "diff_scope", "command"})
        self.assertEqual(by_type["leak_guard"]["paths"], ["."])
        self.assertEqual(by_type["diff_scope"]["max_files"], 30)
        self.assertEqual(
            by_type["diff_scope"]["forbidden_paths"],
            [".github/workflows/", "infra/prod/"],
        )
        self.assertEqual(
            by_type["command"]["command"],
            ["python3", "-m", "unittest", "discover", "-s", "tests"],
        )
        self.assertEqual(doc["seal_paths"], ["."])

    def test_get_template_deep_copy_isolation(self):
        first = get_template("ai-eval")
        first["seal_paths"].append("extra.json")
        first["gates"][0]["paths"].append("mutated")
        second = get_template("ai-eval")
        self.assertEqual(second["seal_paths"], ["eval_results.json"])
        self.assertEqual(second["gates"][0]["paths"], ["."])
        self.assertIsNot(first, second)
        self.assertIsNot(get_template("default"), DEFAULT_CONFIG)

    def test_unknown_template_fail_closed(self):
        with self.assertRaises(ValueError):
            get_template("no-such-template")
        with self.assertRaises(ValueError):
            get_template("")

    def test_create_default_config_template_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = create_default_config(tmp, template="ci-security")
            loaded = load_config(dest)
            self.assertEqual(loaded, get_template("ci-security"))
            classic = create_default_config(tmp, filename="classic.json")
            self.assertEqual(load_config(classic), DEFAULT_CONFIG)

    def test_healthcare_run_check_redacts_ssn_and_mrn(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_default_config(root, template="healthcare-hipaa")
            ssn = "123-45-6789"
            mrn = "MRN: ABC12345"
            dob = "DOB: 1990-01-02"
            _write(root / "policies" / "note.txt", f"patient {ssn} {mrn} {dob}\n")
            result = run_check(root / "proofgate.json")
            self.assertEqual(result["status"], "BLOCKED")
            leak = next(gate for gate in result["gates"] if gate["type"] == "leak_guard")
            self.assertFalse(leak["passed"])
            blob = json.dumps(result)
            self.assertNotIn(ssn, blob)
            self.assertNotIn("ABC12345", blob)
            self.assertNotIn("1990-01-02", blob)
            excerpts = " ".join(match["excerpt"] for match in leak["details"]["matches"])
            self.assertIn("[REDACTED]", excerpts)
            patterns = {match["pattern"] for match in leak["details"]["matches"]}
            self.assertTrue(any(name.startswith("custom_") for name in patterns))


class BadgeTests(unittest.TestCase):
    def test_render_certified_blocked_tampered_are_xml(self):
        digest = "abcdef01" + ("a" * 56)
        certified = render_badge_svg(
            {"status": "CERTIFIED", "receipt_sha256": digest, "code_untweaked": True, "valid": True}
        )
        blocked = render_badge_svg({"status": "BLOCKED", "valid": False, "code_untweaked": True})
        tampered = render_badge_svg(
            {"status": "CERTIFIED", "receipt_sha256": digest, "code_untweaked": False, "valid": True}
        )
        for svg, needle, color in (
            (certified, "CERTIFIED abcdef01", "#00a86b"),
            (blocked, "BLOCKED", "#d9534f"),
            (tampered, "TAMPERED", "#d9534f"),
        ):
            root = ET.fromstring(svg)
            self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
            self.assertEqual(root.attrib["role"], "img")
            self.assertIn(needle, root.attrib["aria-label"])
            title = next(child for child in root if child.tag.endswith("title"))
            self.assertIn(needle, title.text or "")
            self.assertIn(color, svg)
            self.assertIn(needle, svg)

    def test_render_escapes_label_xml_injection(self):
        label = 'Proof<Gate> & "Co"'
        svg = render_badge_svg({"status": "BLOCKED"}, label=label)
        ET.fromstring(svg)
        self.assertNotIn("<Gate>", svg)
        self.assertIn("Proof&lt;Gate&gt;", svg)
        self.assertIn("&amp;", svg)
        self.assertIn("&quot;", svg)
        self.assertIn('role="img"', svg)

    def test_write_badge_certified_and_tampered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "ok.txt"
            _write(sample, "hello proofgate\n")
            config = {
                "schema_version": "1.0",
                "root": ".",
                "gates": [{"id": "leaks", "type": "leak_guard", "paths": ["ok.txt"]}],
                "seal_paths": ["ok.txt"],
            }
            config_path = root / "proofgate.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            receipt_path = root / "receipt.json"
            result = run_check(config_path, receipt_path=receipt_path)
            self.assertEqual(result["status"], "CERTIFIED")
            badge_path = root / "badges" / "proof.svg"
            written, summary = write_badge_svg(receipt_path, badge_path, base_dir=root)
            self.assertEqual(written, badge_path)
            self.assertTrue(summary["certified"])
            self.assertTrue(summary["valid"])
            self.assertTrue(summary["code_untweaked"])
            self.assertEqual(summary["status"], "CERTIFIED")
            self.assertEqual(summary["receipt_sha256"], result["receipt_sha256"])
            self.assertEqual(summary["out_path"], str(badge_path))
            green = badge_path.read_text(encoding="utf-8")
            ET.fromstring(green)
            self.assertIn("#00a86b", green)
            self.assertIn(result["receipt_sha256"][:8], green)
            self.assertIn("CERTIFIED", green)

            original = sample.read_bytes()
            sample.write_bytes(original[:1] + bytes([(original[1] ^ 0x01)]) + original[2:])
            tamper_path = root / "tamper.svg"
            _written, tampered = write_badge_svg(receipt_path, tamper_path, base_dir=root)
            self.assertFalse(tampered["certified"])
            self.assertFalse(tampered["code_untweaked"])
            self.assertEqual(tampered["status"], "CERTIFIED")
            red = tamper_path.read_text(encoding="utf-8")
            ET.fromstring(red)
            self.assertIn("#d9534f", red)
            self.assertIn("TAMPERED", red)
            self.assertNotIn("#00a86b", red)


class CliTemplateBadgeTests(unittest.TestCase):
    def test_cli_init_list_and_template(self):
        import contextlib, io
        from proofgate.cli import main as cli_main

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["init", "--list-templates"])
        self.assertEqual(code, 0)
        names = buf.getvalue().strip().splitlines()
        self.assertEqual(names, ["ai-eval", "ci-security", "default", "healthcare-hipaa"])

        with tempfile.TemporaryDirectory() as tmp:
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                code2 = cli_main(["init", "--target", tmp, "--template", "ai-eval"])
            self.assertEqual(code2, 0)
            cfg = json.loads((Path(tmp) / "proofgate.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["seal_paths"], ["eval_results.json"])

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code3 = cli_main(["init", "--target", tmp, "--template", "does-not-exist"])
            self.assertEqual(code3, 1)

    def test_cli_badge_exit_codes(self):
        import contextlib, io
        from proofgate.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "app.py"
            sample.write_text("X = 1\n", encoding="utf-8")
            cfg = root / "proofgate.json"
            cfg.write_text(
                json.dumps({"gates": [{"id": "leaks", "type": "leak_guard", "paths": ["app.py"]}], "seal_paths": ["app.py"]}),
                encoding="utf-8",
            )
            receipt = root / "receipt.json"
            badge_ok = root / "ok.svg"
            badge_bad = root / "bad.svg"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["check", "--config", str(cfg), "--receipt", str(receipt)]), 0)
                self.assertEqual(cli_main(["badge", str(receipt), "--out", str(badge_ok), "--base-dir", str(root)]), 0)
            self.assertIn("CERTIFIED", badge_ok.read_text(encoding="utf-8"))

            sample.write_text("X = 2\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["badge", str(receipt), "--out", str(badge_bad), "--base-dir", str(root)]), 1)
            self.assertIn("TAMPERED", badge_bad.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
