"""SARIF v2.1.0 exporter for ProofGate receipts (GitHub Code Scanning ready).

Pure Python standard library only. Never emits unredacted secret values.
"""

from __future__ import annotations

import json
from pathlib import Path

from proofgate import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFO_URI = "https://sanfire.in/proof.html"

_RULE_CATALOG: dict[str, dict[str, str]] = {
    "command": {
        "id": "proofgate/command",
        "name": "CommandGateFailure",
        "short": "Deterministic command gate failed or breached numeric metric threshold.",
    },
    "json_artifact": {
        "id": "proofgate/json_artifact",
        "name": "JsonArtifactGateFailure",
        "short": "Required JSON artifact missing, invalid, or outside declared bounds.",
    },
    "leak_guard": {
        "id": "proofgate/leak_guard",
        "name": "LeakGuardViolation",
        "short": "Secret token or forbidden regex pattern detected (redacted).",
    },
    "diff_scope": {
        "id": "proofgate/diff_scope",
        "name": "DiffScopeViolation",
        "short": "Changed files touched a protected path or exceeded max_files.",
    },
    "config": {
        "id": "proofgate/config",
        "name": "InvalidProofGateConfig",
        "short": "ProofGate configuration invalid or unreadable (fail-closed).",
    },
    "seal": {
        "id": "proofgate/seal",
        "name": "SealPathError",
        "short": "Configured seal_paths entry could not be hashed (fail-closed).",
    },
}


def _norm_uri(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        return "proofgate.json"
    cleaned = raw.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    return cleaned or "proofgate.json"


def _rule_for(gate_type: str) -> dict[str, object]:
    meta = _RULE_CATALOG.get(gate_type)
    if meta is None:
        rule_id = f"proofgate/{gate_type or 'unknown'}"
        return {
            "id": rule_id,
            "name": "ProofGateFailClosed",
            "shortDescription": {"text": f"Fail-closed ProofGate check ({gate_type or 'unknown'})."},
            "defaultConfiguration": {"level": "error"},
        }
    return {
        "id": meta["id"],
        "name": meta["name"],
        "shortDescription": {"text": meta["short"]},
        "defaultConfiguration": {"level": "error"},
    }


def _location(uri: str, line: int | None = None) -> dict[str, object]:
    phys: dict[str, object] = {"artifactLocation": {"uri": _norm_uri(uri)}}
    if isinstance(line, int) and line >= 1:
        phys["region"] = {"startLine": line}
    return {"physicalLocation": phys}


def render_sarif(result: dict, tool_version: str = __version__) -> dict:
    """Convert a ProofGate ``run_check`` result dict into a SARIF v2.1.0 object."""
    gates = result.get("gates") if isinstance(result, dict) else []
    if not isinstance(gates, list):
        gates = []

    config_uri = _norm_uri(result.get("config_path") if isinstance(result, dict) else None)
    rules_by_id: dict[str, dict[str, object]] = {}
    sarif_results: list[dict[str, object]] = []

    for gate in gates:
        if not isinstance(gate, dict):
            continue
        gate_type = str(gate.get("type") or "unknown")
        gate_id = str(gate.get("id") or gate_type)
        rule = _rule_for(gate_type)
        rule_id = str(rule["id"])
        rules_by_id.setdefault(rule_id, rule)

        if gate.get("passed") is True:
            continue

        summary = str(gate.get("summary") or "gate failed")
        details = gate.get("details") if isinstance(gate.get("details"), dict) else {}

        if gate_type == "leak_guard" and isinstance(details.get("matches"), list) and details["matches"]:
            for match in details["matches"]:
                if not isinstance(match, dict):
                    continue
                file_uri = _norm_uri(str(match.get("file") or config_uri))
                line_no = match.get("line") if isinstance(match.get("line"), int) else None
                pattern_name = str(match.get("pattern") or "secret")
                excerpt = str(match.get("excerpt") or "[REDACTED]")
                sarif_results.append(
                    {
                        "ruleId": rule_id,
                        "level": "error",
                        "message": {
                            "text": f"[{gate_id}] {pattern_name} matched (redacted): {excerpt}"
                        },
                        "locations": [_location(file_uri, line_no)],
                    }
                )
            continue

        if gate_type == "diff_scope" and isinstance(details.get("forbidden_hits"), list) and details["forbidden_hits"]:
            for hit_path in details["forbidden_hits"]:
                sarif_results.append(
                    {
                        "ruleId": rule_id,
                        "level": "error",
                        "message": {"text": f"[{gate_id}] Protected path modified: {hit_path}"},
                        "locations": [_location(str(hit_path))],
                    }
                )
            continue

        target_uri = config_uri
        if gate_type == "json_artifact" and isinstance(details.get("path"), str) and details["path"]:
            target_uri = details["path"]

        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": "error",
                "message": {"text": f"[{gate_id}] {summary}"},
                "locations": [_location(target_uri)],
            }
        )

    sealed_files = result.get("sealed_files") if isinstance(result, dict) else {}
    sealed_count = len(sealed_files) if isinstance(sealed_files, dict) else 0

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ProofGate",
                        "version": tool_version,
                        "informationUri": INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
                "properties": {
                    "status": result.get("status") if isinstance(result, dict) else "BLOCKED",
                    "passed": bool(result.get("passed")) if isinstance(result, dict) else False,
                    "receipt_sha256": result.get("receipt_sha256") if isinstance(result, dict) else None,
                    "sealed_file_count": sealed_count,
                },
            }
        ],
    }


def write_sarif(result: dict, sarif_path: str | Path) -> Path:
    """Render and write a SARIF v2.1.0 report to ``sarif_path``."""
    destination = Path(sarif_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = render_sarif(result)
    destination.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return destination
