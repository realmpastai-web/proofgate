"""Load and initialize ProofGate JSON configuration. Stdlib only."""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG: dict = {
    "schema_version": "1.0",
    "seal_paths": ["."],
    "gates": [
        {
            "id": "leak-guard",
            "type": "leak_guard",
            "paths": ["."],
        },
        {
            "id": "py-compile",
            "type": "command",
            "command": [
                "python3",
                "-c",
                (
                    "import pathlib, py_compile, sys\n"
                    "files = [p for p in pathlib.Path('.').rglob('*.py') "
                    "if '__pycache__' not in p.parts and '.git' not in p.parts]\n"
                    "ok = True\n"
                    "for f in files:\n"
                    "    try:\n"
                    "        py_compile.compile(str(f), doraise=True)\n"
                    "    except py_compile.PyCompileError:\n"
                    "        ok = False\n"
                    "sys.exit(0 if ok else 1)\n"
                ),
            ],
            "timeout": 120,
            "expected_exit": 0,
        },
    ],
}


def create_default_config(
    target_dir: str | Path,
    filename: str = "proofgate.json",
    template: str = "default",
) -> Path:
    """Write a starter config and return its path. Overwrites an existing file.

    ``template`` defaults to ``default`` (same document as ``DEFAULT_CONFIG``).
    Unknown template names raise ValueError before any file is written.
    """
    # Local import keeps config importable while templates reuse DEFAULT_CONFIG.
    from proofgate.templates import get_template

    document = get_template(template)
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / filename
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, indent=2, sort_keys=False) + "\n"
    destination.write_text(payload, encoding="utf-8")
    return destination


def load_config(config_path: str | Path) -> dict:
    """Parse a ProofGate config file. Raises FileNotFoundError or ValueError."""
    path = Path(config_path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(f"config not found: {path}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("config root must be a JSON object")
    return data
