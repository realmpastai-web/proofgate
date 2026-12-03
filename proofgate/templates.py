"""Named ProofGate v1.0 starter configs. Stdlib only."""

from __future__ import annotations

import copy

from proofgate.config import DEFAULT_CONFIG

_AI_EVAL: dict = {
    "schema_version": "1.0",
    "seal_paths": ["eval_results.json"],
    "gates": [
        {
            "id": "leak-guard",
            "type": "leak_guard",
            "paths": ["."],
        },
        {
            "id": "eval-artifact",
            "type": "json_artifact",
            "path": "eval_results.json",
            "required_keys": ["pass_rate", "cases"],
            "numeric_bounds": {"pass_rate": {"min": 0.95, "max": 1.0}},
        },
        {
            "id": "diff-scope",
            "type": "diff_scope",
            "max_files": 25,
            "forbidden_paths": [".github/workflows/", ".env"],
        },
    ],
}

_HEALTHCARE_HIPAA: dict = {
    "schema_version": "1.0",
    "seal_paths": ["policies"],
    "gates": [
        {
            "id": "leak-guard",
            "type": "leak_guard",
            "paths": ["."],
            "forbidden_patterns": [
                r"\b\d{3}-\d{2}-\d{4}\b",
                r"(?i)\bMRN\s*[:#]\s*[A-Z0-9\-]{5,}",
                r"(?i)\bDOB\s*[:=]\s*\d{2,4}[-/]\d{2}[-/]\d{2,4}",
            ],
        },
        {
            "id": "diff-scope",
            "type": "diff_scope",
            "forbidden_paths": ["compliance/", ".github/workflows/"],
        },
    ],
}

_CI_SECURITY: dict = {
    "schema_version": "1.0",
    "seal_paths": ["."],
    "gates": [
        {
            "id": "leak-guard",
            "type": "leak_guard",
            "paths": ["."],
        },
        {
            "id": "diff-scope",
            "type": "diff_scope",
            "max_files": 30,
            "forbidden_paths": [".github/workflows/", "infra/prod/"],
        },
        {
            "id": "unit-tests",
            "type": "command",
            "command": ["python3", "-m", "unittest", "discover", "-s", "tests"],
            "timeout": 120,
            "expected_exit": 0,
        },
    ],
}

TEMPLATES: dict[str, dict] = {
    "default": copy.deepcopy(DEFAULT_CONFIG),
    "ai-eval": _AI_EVAL,
    "healthcare-hipaa": _HEALTHCARE_HIPAA,
    "ci-security": _CI_SECURITY,
}


def list_templates() -> list[str]:
    """Sorted template names."""
    return sorted(TEMPLATES)


def get_template(name: str) -> dict:
    """Deep-copied config. Unknown names raise ValueError (fail closed)."""
    try:
        found = TEMPLATES[name]
    except (KeyError, TypeError) as exc:
        known = ", ".join(list_templates())
        raise ValueError(f"unknown template: {name!r}; known: {known}") from exc
    if not isinstance(found, dict):
        raise ValueError(f"unknown template: {name!r}")
    return copy.deepcopy(found)
