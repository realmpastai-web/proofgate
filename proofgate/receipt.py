"""Tamper-evident ProofGate receipts. Canonical JSON SHA-256, no third-party code."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

HASH_EXCLUDE = frozenset({"receipt_sha256", "receipt_path"})


def canonical_bytes(result: dict) -> bytes:
    """Stable UTF-8 JSON used for receipt_sha256. Drops hash and path fields."""
    payload = {key: value for key, value in result.items() if key not in HASH_EXCLUDE}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_receipt_sha256(result: dict) -> str:
    return hashlib.sha256(canonical_bytes(result)).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _status_consistent(data: dict) -> bool:
    gates = data.get("gates")
    if not isinstance(gates, list):
        return False
    all_passed = all(isinstance(gate, dict) and gate.get("passed") is True for gate in gates)
    status = data.get("status")
    passed = data.get("passed")
    if status == "CERTIFIED":
        return all_passed and passed is True
    if status == "BLOCKED":
        return (not all_passed) and passed is False
    return False


def verify_receipt(receipt_path: str | Path, base_dir: str | Path | None = None) -> dict:
    """Check receipt self-hash and every sealed file byte. Fail closed.

    ``valid`` is True only when the canonical hash matches and the certified/blocked
    status agrees with gate results (a flipped status without a matching body fails).
    ``code_untweaked`` is True only when every sealed path exists and matches.
    """
    path = Path(receipt_path)
    root = Path(base_dir) if base_dir is not None else Path.cwd()
    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {
            "valid": False,
            "code_untweaked": False,
            "errors": [f"unreadable receipt: {exc}"],
            "checked_files": 0,
        }
    if not isinstance(data, dict):
        return {
            "valid": False,
            "code_untweaked": False,
            "errors": ["receipt root must be a JSON object"],
            "checked_files": 0,
        }

    expected = data.get("receipt_sha256")
    actual = compute_receipt_sha256(data)
    if not isinstance(expected, str) or expected != actual:
        errors.append("receipt_sha256 mismatch")
    if not _status_consistent(data):
        errors.append("forged or inconsistent status")

    sealed = data.get("sealed_files")
    checked = 0
    code_ok = True
    if not isinstance(sealed, dict):
        errors.append("sealed_files missing or not an object")
        code_ok = False
    else:
        for rel in sorted(sealed):
            checked += 1
            recorded = sealed[rel]
            # Reject absolute and parent traversal so a receipt cannot point outside root.
            rel_path = Path(str(rel))
            if rel_path.is_absolute() or ".." in rel_path.parts:
                errors.append(f"illegal sealed path: {rel}")
                code_ok = False
                continue
            file_path = root / rel_path
            if not file_path.is_file():
                errors.append(f"missing sealed file: {rel}")
                code_ok = False
                continue
            try:
                current = sha256_file(file_path)
            except OSError as exc:
                errors.append(f"unreadable sealed file: {rel}: {exc}")
                code_ok = False
                continue
            if current != recorded:
                errors.append(f"hash mismatch: {rel}")
                code_ok = False

    return {
        "valid": not errors or (
            "receipt_sha256 mismatch" not in errors
            and "forged or inconsistent status" not in errors
            and "sealed_files missing or not an object" not in errors
            and not any(
                item.startswith("unreadable") or item.startswith("illegal sealed path:")
                for item in errors
            )
        ),
        "code_untweaked": code_ok and isinstance(sealed, dict),
        "errors": errors,
        "checked_files": checked,
    }


def _cell(value: object) -> str:
    text = str(value).replace("|", "\\|").replace("\n", " ")
    return text


def render_markdown(result: dict) -> str:
    """GitHub-flavored markdown table of gate outcomes plus the receipt hash."""
    status = _cell(result.get("status", ""))
    digest = _cell(result.get("receipt_sha256", ""))
    lines = [
        "## ProofGate receipt",
        "",
        f"**Status:** {status}",
        f"**Receipt SHA-256:** `{digest}`",
        "",
        "| Gate | Type | Result | Duration | Summary |",
        "| --- | --- | --- | --- | --- |",
    ]
    gates = result.get("gates")
    if isinstance(gates, list):
        for gate in gates:
            if not isinstance(gate, dict):
                lines.append("| | | FAIL | | malformed gate result |")
                continue
            outcome = "PASS" if gate.get("passed") is True else "FAIL"
            duration = gate.get("duration_ms", "")
            lines.append(
                "| {id} | {typ} | {outcome} | {duration} ms | {summary} |".format(
                    id=_cell(gate.get("id", "")),
                    typ=_cell(gate.get("type", "")),
                    outcome=outcome,
                    duration=_cell(duration),
                    summary=_cell(gate.get("summary", "")),
                )
            )
    lines.append("")
    return "\n".join(lines)
