"""Deterministic flat SVG badges for ProofGate receipts. Stdlib only."""

from __future__ import annotations

import json
from pathlib import Path

from xml.sax.saxutils import escape

from proofgate.receipt import verify_receipt

_GREEN = "#00a86b"
_RED = "#d9534f"
_LABEL_BG = "#555555"
_TEXT = "#ffffff"
_HEIGHT = 20
_FONT = "Verdana,DejaVu Sans,sans-serif"
_CHAR_PX = 7
_PAD = 8


def _xml(value: str) -> str:
    return escape(value, {'"': "&quot;", "'": "&apos;"})


def _message(result: dict) -> tuple[bool, str]:
    """Return (green, right-hand text). Tamper is fail-closed and wins."""
    code_untweaked = result.get("code_untweaked")
    status = result.get("status")
    valid = result.get("valid")
    digest = result.get("receipt_sha256")
    short = digest[:8] if isinstance(digest, str) and digest else None
    if code_untweaked is False:
        return False, "TAMPERED"
    green = status == "CERTIFIED" or (valid is True and code_untweaked is True)
    if green:
        text = f"CERTIFIED {short}" if short else "CERTIFIED"
        return True, text
    return False, "BLOCKED"


def render_badge_svg(result_or_report: dict, label: str = "ProofGate") -> str:
    """Flat SVG badge. Green only for CERTIFIED or a valid untweaked report."""
    if not isinstance(result_or_report, dict):
        result_or_report = {}
    green, message = _message(result_or_report)
    color = _GREEN if green else _RED
    label_text = label if isinstance(label, str) else "ProofGate"
    label_w = _PAD * 2 + _CHAR_PX * len(label_text)
    message_w = _PAD * 2 + _CHAR_PX * len(message)
    width = label_w + message_w
    aria = f"{label_text}: {message}"
    label_x = label_w // 2
    message_x = label_w + message_w // 2
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{_HEIGHT}" '
        f'role="img" aria-label="{_xml(aria)}">\n'
        f"  <title>{_xml(aria)}</title>\n"
        f'  <rect width="{label_w}" height="{_HEIGHT}" fill="{_LABEL_BG}"/>\n'
        f'  <rect x="{label_w}" width="{message_w}" height="{_HEIGHT}" fill="{color}"/>\n'
        f'  <g fill="{_TEXT}" text-anchor="middle" font-family="{_FONT}" font-size="11">\n'
        f'    <text x="{label_x}" y="14">{_xml(label_text)}</text>\n'
        f'    <text x="{message_x}" y="14">{_xml(message)}</text>\n'
        "  </g>\n"
        "</svg>\n"
    )


def _read_receipt(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def write_badge_svg(
    receipt_path: str | Path,
    out_path: str | Path,
    base_dir: str | Path | None = None,
    label: str = "ProofGate",
) -> tuple[Path, dict]:
    """Verify a receipt and write a fail-closed badge.

    Green only when verification is valid, sealed bytes are untweaked, and the
    receipt status is CERTIFIED. Any other case is red (TAMPERED or BLOCKED).
    """
    verify = verify_receipt(receipt_path, base_dir=base_dir)
    receipt = _read_receipt(Path(receipt_path))
    status = receipt.get("status")
    status_text = status if isinstance(status, str) else ""
    digest = receipt.get("receipt_sha256")
    digest_text = digest if isinstance(digest, str) else None
    valid = verify.get("valid") is True
    untweaked = verify.get("code_untweaked") is True
    certified = valid and untweaked and status_text == "CERTIFIED"
    # Drop CERTIFIED unless every fail-closed condition holds, so a forged
    # status cannot paint the badge green. Preserve an explicit tamper flag.
    render_doc = {
        "status": "CERTIFIED" if certified else "BLOCKED",
        "valid": certified,
        "code_untweaked": verify.get("code_untweaked"),
        "receipt_sha256": digest_text,
    }
    svg = render_badge_svg(render_doc, label=label)
    destination = Path(out_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(svg, encoding="utf-8")
    summary = {
        "certified": certified,
        "valid": valid,
        "code_untweaked": untweaked,
        "status": status_text,
        "receipt_sha256": digest_text,
        "out_path": str(destination),
    }
    return destination, summary
