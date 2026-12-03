"""Fail-closed deterministic release gates. Unknown types do not pass."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from proofgate.config import load_config
from proofgate.receipt import compute_receipt_sha256, sha256_file

SKIP_DIR_NAMES = frozenset({".git", "__pycache__", "node_modules"})
BINARY_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".zip", ".gz", ".bz2",
    ".xz", ".7z", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".pdf",
    ".so", ".dll", ".class", ".jar", ".pyc", ".pyo", ".wasm", ".bin",
})

# Patterns are concatenated so this source file does not contain a live secret.
_BUILTIN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai", re.compile("sk-" + r"(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("anthropic", re.compile("sk-ant-" + r"[A-Za-z0-9_\-]{20,}")),
    ("xai", re.compile("xai-" + r"[A-Za-z0-9]{20,}")),
    ("github", re.compile(r"gh[pousr]_" + r"[A-Za-z0-9_]{20,}" + r"|github_pat_" + r"[A-Za-z0-9_]{20,}")),
    ("aws_access_key", re.compile("AKIA" + r"[0-9A-Z]{16}")),
    (
        "aws_secret_key",
        re.compile(
            r"(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*['\"]?"
            + r"[A-Za-z0-9/+=]{40}"
        ),
    ),
    ("google_api", re.compile("AIza" + r"[0-9A-Za-z_\-]{35}")),
    (
        "pem_private_key",
        re.compile(
            "-----BEGIN "
            + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?"
            + "PRIVATE KEY-----"
        ),
    ),
)

REDACTED = "[REDACTED]"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _resolve_root(config_path: Path, config: dict) -> Path:
    raw = config.get("root")
    if raw is None or raw == "":
        return config_path.parent.resolve()
    candidate = Path(str(raw))
    if not candidate.is_absolute():
        candidate = config_path.parent / candidate
    return candidate.resolve()


def _rel(path: Path, root: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _gate_shell(passed: bool, gate_id: str, gate_type: str, started: float, summary: str, details: dict) -> dict:
    elapsed = int((time.perf_counter() - started) * 1000)
    if elapsed < 0:
        elapsed = 0
    return {
        "id": gate_id,
        "type": gate_type,
        "passed": passed,
        "duration_ms": elapsed,
        "summary": summary,
        "details": details,
    }


def _lookup_key(document: object, key: str) -> tuple[bool, object]:
    current = document
    for part in str(key).split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def _as_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _parse_json_text(text: str) -> object | None:
    stripped = text.strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass
    start_obj = stripped.find("{")
    start_arr = stripped.find("[")
    starts = [index for index in (start_obj, start_arr) if index >= 0]
    if not starts:
        return None
    start = min(starts)
    try:
        parsed, _end = json.JSONDecoder().raw_decode(stripped[start:])
    except json.JSONDecodeError:
        return None
    return parsed


def _run_command(spec: dict, root: Path) -> tuple[bool, str, dict]:
    argv = spec.get("argv", spec.get("command"))
    if isinstance(argv, str):
        use_shell = True
        display = argv
        launch: str | list[str] = argv
    elif isinstance(argv, list) and argv and all(isinstance(part, str) and part != "" for part in argv):
        use_shell = False
        display = " ".join(argv)
        launch = argv
    else:
        return False, "command missing or not a string/argv list", {"reason": "bad_command"}

    cwd_raw = spec.get("cwd")
    cwd = root if cwd_raw in (None, "") else (root / str(cwd_raw))
    if not cwd.is_dir():
        return False, f"command cwd does not exist: {cwd_raw}", {"reason": "bad_cwd"}

    timeout = spec.get("timeout", 60)
    try:
        timeout_s = float(timeout)
    except (TypeError, ValueError):
        return False, "timeout is not a number", {"reason": "bad_timeout"}
    if timeout_s <= 0:
        return False, "timeout must be positive", {"reason": "bad_timeout"}

    expected = spec.get("expected_exit", 0)
    if isinstance(expected, bool) or not isinstance(expected, int):
        return False, "expected_exit must be an integer", {"reason": "bad_expected_exit"}

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        completed = subprocess.run(
            launch,
            cwd=str(cwd),
            shell=use_shell,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return False, f"command timed out after {timeout_s}s", {
            "reason": "timeout",
            "timeout": timeout_s,
            "command": display,
            "stdout_tail": (exc.stdout or "")[-400:] if isinstance(exc.stdout, str) else "",
            "stderr_tail": (exc.stderr or "")[-400:] if isinstance(exc.stderr, str) else "",
        }
    except OSError as exc:
        return False, f"command failed to start: {exc}", {"reason": "os_error", "command": display}

    details: dict = {
        "exit_code": completed.returncode,
        "expected_exit": expected,
        "command": display,
        "stdout_tail": (completed.stdout or "")[-400:],
        "stderr_tail": (completed.stderr or "")[-400:],
    }
    if completed.returncode != expected:
        return False, f"exit {completed.returncode} != expected {expected}", details

    needle = spec.get("stdout_contains")
    if needle is not None:
        if not isinstance(needle, str):
            return False, "stdout_contains must be a string", details
        if needle not in (completed.stdout or ""):
            details["stdout_contains"] = needle
            return False, "stdout missing required text", details

    metric = spec.get("json_metric")
    if metric is not None:
        if not isinstance(metric, dict):
            return False, "json_metric must be an object", details
        ok, summary = _check_json_metric(metric, completed.stdout or "", root)
        details["json_metric"] = metric.get("metric_key")
        if not ok:
            return False, summary, details

    return True, f"exit {completed.returncode}", details


def _check_json_metric(metric: dict, stdout: str, root: Path) -> tuple[bool, str]:
    key = metric.get("metric_key")
    if not isinstance(key, str) or key == "":
        return False, "json_metric.metric_key missing"
    has_min = "min_value" in metric
    has_max = "max_value" in metric
    if not has_min and not has_max:
        return False, "json_metric needs min_value and/or max_value"
    source = metric.get("json_file")
    if source:
        file_path = Path(str(source))
        if not file_path.is_absolute():
            file_path = root / file_path
        try:
            parsed = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return False, f"json_metric file unreadable: {exc}"
    else:
        parsed = _parse_json_text(stdout)
        if parsed is None:
            return False, "json_metric stdout is not JSON"
    found, value = _lookup_key(parsed, key)
    if not found:
        return False, f"json_metric key missing: {key}"
    number = _as_number(value)
    if number is None:
        return False, f"json_metric {key} is not numeric"
    if has_min:
        minimum = _as_number(metric.get("min_value"))
        if minimum is None or number < minimum:
            return False, f"json_metric {key}={number} below min"
    if has_max:
        maximum = _as_number(metric.get("max_value"))
        if maximum is None or number > maximum:
            return False, f"json_metric {key}={number} above max"
    return True, "metric within bounds"


def _run_json_artifact(spec: dict, root: Path) -> tuple[bool, str, dict]:
    raw_path = spec.get("path")
    if not isinstance(raw_path, str) or raw_path == "":
        return False, "json_artifact path missing", {"reason": "bad_path"}
    file_path = Path(raw_path)
    if not file_path.is_absolute():
        file_path = root / file_path
    if not file_path.is_file():
        return False, f"json artifact missing: {raw_path}", {"reason": "missing"}
    try:
        document = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return False, f"json artifact invalid: {exc}", {"reason": "invalid_json"}
    if not isinstance(document, dict):
        return False, "json artifact root must be an object", {"reason": "not_object"}

    required = spec.get("required_keys") or []
    if not isinstance(required, list) or not all(isinstance(item, str) for item in required):
        return False, "required_keys must be a list of strings", {"reason": "bad_required_keys"}
    missing = [key for key in required if not _lookup_key(document, key)[0]]
    if missing:
        return False, "missing keys: " + ", ".join(missing), {"missing_keys": missing}

    bounds = spec.get("numeric_bounds") or {}
    if not isinstance(bounds, dict):
        return False, "numeric_bounds must be an object", {"reason": "bad_bounds"}
    for key, rule in bounds.items():
        if not isinstance(rule, dict):
            return False, f"numeric_bounds.{key} must be an object", {"reason": "bad_bounds"}
        found, value = _lookup_key(document, str(key))
        if not found:
            return False, f"bounded key missing: {key}", {"missing_bound_key": key}
        number = _as_number(value)
        if number is None:
            return False, f"bounded key not numeric: {key}", {"bad_bound_key": key}
        if "min" in rule:
            minimum = _as_number(rule.get("min"))
            if minimum is None or number < minimum:
                return False, f"{key}={number} below min", {"key": key, "value": number}
        if "max" in rule:
            maximum = _as_number(rule.get("max"))
            if maximum is None or number > maximum:
                return False, f"{key}={number} above max", {"key": key, "value": number}
        if "min" not in rule and "max" not in rule:
            return False, f"numeric_bounds.{key} needs min and/or max", {"reason": "bad_bounds"}

    non_empty = spec.get("non_empty_keys") or []
    if not isinstance(non_empty, list) or not all(isinstance(item, str) for item in non_empty):
        return False, "non_empty_keys must be a list of strings", {"reason": "bad_non_empty"}
    for key in non_empty:
        found, value = _lookup_key(document, key)
        if not found or _is_empty(value):
            return False, f"empty or missing key: {key}", {"empty_key": key}

    return True, f"json artifact ok ({len(required)} required keys)", {"path": raw_path}


def _is_empty(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() == ""
    if isinstance(value, (list, dict, tuple)):
        return len(value) == 0
    return False


def _iter_scan_files(root: Path, paths: list[str], globs: list[str] | None) -> list[Path]:
    found: list[Path] = []
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate
        if not candidate.exists():
            continue
        if candidate.is_file():
            files = [candidate]
        else:
            files = [item for item in candidate.rglob("*") if item.is_file()]
        for file_path in files:
            if any(part in SKIP_DIR_NAMES for part in file_path.parts):
                continue
            if file_path.is_symlink():
                continue
            if file_path.suffix.lower() in BINARY_SUFFIXES:
                continue
            if globs:
                try:
                    relative = file_path.resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    relative = file_path.name
                if not any(fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(file_path.name, pattern) for pattern in globs):
                    continue
            found.append(file_path)
    # Stable order, unique.
    unique = sorted({path.resolve() for path in found})
    return unique


def _redact(line: str, pattern: re.Pattern[str]) -> str:
    return pattern.sub(REDACTED, line)


def _run_leak_guard(spec: dict, root: Path) -> tuple[bool, str, dict]:
    raw_paths = spec.get("paths")
    if raw_paths is None:
        raw_paths = ["."]
    if isinstance(raw_paths, str):
        raw_paths = [raw_paths]
    if not isinstance(raw_paths, list) or not all(isinstance(item, str) for item in raw_paths):
        return False, "leak_guard paths must be a string or list of strings", {"reason": "bad_paths"}
    globs = spec.get("globs")
    if globs is not None and (not isinstance(globs, list) or not all(isinstance(item, str) for item in globs)):
        return False, "leak_guard globs must be a list of strings", {"reason": "bad_globs"}

    custom_raw = spec.get("forbidden_patterns") or []
    if not isinstance(custom_raw, list) or not all(isinstance(item, str) for item in custom_raw):
        return False, "forbidden_patterns must be a list of strings", {"reason": "bad_patterns"}
    custom: list[tuple[str, re.Pattern[str]]] = []
    for index, expression in enumerate(custom_raw):
        try:
            custom.append((f"custom_{index}", re.compile(expression)))
        except re.error as exc:
            return False, f"invalid forbidden pattern: {exc}", {"reason": "bad_regex", "pattern": expression}

    patterns = list(_BUILTIN_SECRET_PATTERNS) + custom
    matches: list[dict] = []
    files = _iter_scan_files(root, raw_paths, globs)
    missing_roots = []
    for raw in raw_paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate
        if not candidate.exists():
            missing_roots.append(raw)
    if missing_roots:
        return False, "leak_guard path does not exist: " + ", ".join(missing_roots), {
            "reason": "missing_path",
            "paths": missing_roots,
        }

    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return False, f"unreadable scan target: {file_path.name}", {"reason": "unreadable"}
        try:
            relative = _rel(file_path, root)
        except ValueError:
            relative = file_path.name
        for line_no, line in enumerate(text.splitlines(), start=1):
            for name, pattern in patterns:
                if pattern.search(line):
                    redacted = line
                    for _pname, compiled in patterns:
                        redacted = _redact(redacted, compiled)
                    # Belt: if a full match survived, drop the raw line.
                    if pattern.search(redacted):
                        redacted = REDACTED
                    matches.append({
                        "file": relative,
                        "line": line_no,
                        "pattern": name,
                        "excerpt": redacted.strip()[:240],
                    })
                    if len(matches) >= 100:
                        return False, f"{len(matches)} secret matches (truncated)", {
                            "matches": matches,
                            "truncated": True,
                            "files_scanned": len(files),
                        }
    if matches:
        first = matches[0]
        return False, f"{len(matches)} secret match(es); first {first['file']}:{first['line']}", {
            "matches": matches,
            "files_scanned": len(files),
        }
    return True, f"no secrets in {len(files)} file(s)", {"files_scanned": len(files), "matches": []}


def _parse_porcelain(text: str) -> list[str]:
    paths: list[str] = []
    for raw_line in text.splitlines():
        if len(raw_line) < 4:
            continue
        payload = raw_line[3:]
        if " -> " in payload:
            _old, new = payload.split(" -> ", 1)
            paths.append(_unquote_git(new.strip()))
            paths.append(_unquote_git(_old.strip()))
        else:
            paths.append(_unquote_git(payload.strip()))
    return [item for item in paths if item]


def _unquote_git(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value[1:-1]
    return value


def _norm_rel(raw: str) -> str:
    cleaned = str(raw).replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _path_forbidden(rel: str, patterns: list[str]) -> bool:
    normal = _norm_rel(rel)
    for pattern in patterns:
        rule = _norm_rel(pattern)
        if rule == "":
            continue
        if fnmatch.fnmatch(normal, rule) or fnmatch.fnmatch(Path(normal).name, rule):
            return True
        if rule.endswith("/"):
            prefix = rule[:-1]
            if normal == prefix or normal.startswith(rule) or normal.startswith(prefix + "/"):
                return True
        elif normal == rule or normal.startswith(rule + "/"):
            return True
    return False


def _run_diff_scope(spec: dict, root: Path) -> tuple[bool, str, dict]:
    forbidden = spec.get("forbidden_paths") or []
    if not isinstance(forbidden, list) or not all(isinstance(item, str) for item in forbidden):
        return False, "forbidden_paths must be a list of strings", {"reason": "bad_forbidden"}
    max_files = spec.get("max_files")
    if max_files is not None and (isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 0):
        return False, "max_files must be a non-negative integer", {"reason": "bad_max_files"}

    if "files" in spec:
        listed = spec.get("files")
        if not isinstance(listed, list) or not all(isinstance(item, str) for item in listed):
            return False, "files must be a list of strings", {"reason": "bad_files"}
        changed = [_norm_rel(item) for item in listed]
        source = "explicit"
    else:
        try:
            completed = subprocess.run(
                ["git", "status", "--porcelain", "-uall"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"git status failed: {exc}", {"reason": "git_failed"}
        if completed.returncode != 0:
            err = (completed.stderr or "").strip()[:300]
            return False, f"git status failed: {err or completed.returncode}", {"reason": "git_failed"}
        changed = _parse_porcelain(completed.stdout)
        source = "git"

    blocked = [item for item in changed if _path_forbidden(item, forbidden)]
    details = {"source": source, "changed": changed, "forbidden_hits": blocked, "count": len(changed)}
    if blocked:
        return False, "forbidden paths changed: " + ", ".join(blocked[:10]), details
    if max_files is not None and len(changed) > max_files:
        return False, f"{len(changed)} changed files exceeds max_files {max_files}", details
    return True, f"{len(changed)} changed file(s) within scope", details


_DISPATCH = {
    "command": _run_command,
    "json_artifact": _run_json_artifact,
    "leak_guard": _run_leak_guard,
    "diff_scope": _run_diff_scope,
}


def _execute_gate(spec: object, index: int, root: Path) -> dict:
    started = time.perf_counter()
    if not isinstance(spec, dict):
        return _gate_shell(False, f"gate-{index}", "invalid", started, "gate spec must be an object", {})
    gate_id = spec.get("id")
    if not isinstance(gate_id, str) or gate_id == "":
        gate_id = f"gate-{index}"
    gate_type = spec.get("type")
    if not isinstance(gate_type, str) or gate_type not in _DISPATCH:
        label = gate_type if isinstance(gate_type, str) else "missing"
        return _gate_shell(
            False,
            gate_id,
            label,
            started,
            f"unknown gate type: {label}",
            {"reason": "unknown_type"},
        )
    try:
        passed, summary, details = _DISPATCH[gate_type](spec, root)
    except Exception as exc:  # fail closed on programmer or environment faults
        passed, summary, details = False, f"gate raised {type(exc).__name__}: {exc}", {"reason": "exception"}
    if not isinstance(passed, bool):
        passed = False
        summary = "gate returned non-boolean"
    return _gate_shell(bool(passed), gate_id, gate_type, started, str(summary), details if isinstance(details, dict) else {})


def _collect_sealed(root: Path, seal_paths: list[str]) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    files: dict[str, str] = {}
    for raw in seal_paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate
        if not candidate.exists():
            errors.append(f"seal path missing: {raw}")
            continue
        targets = [candidate] if candidate.is_file() else [item for item in candidate.rglob("*") if item.is_file()]
        for file_path in targets:
            if any(part in SKIP_DIR_NAMES for part in file_path.parts):
                continue
            if file_path.is_symlink():
                continue
            try:
                relative = _rel(file_path, root)
            except ValueError:
                errors.append(f"seal path escapes root: {raw}")
                continue
            if ".." in Path(relative).parts:
                errors.append(f"seal path escapes root: {relative}")
                continue
            try:
                files[relative] = sha256_file(file_path)
            except OSError as exc:
                errors.append(f"unreadable seal file: {relative}: {exc}")
    return dict(sorted(files.items())), errors


def _git_commit(root: Path) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    token = (completed.stdout or "").strip()
    if not token or any(char.isspace() for char in token):
        return None
    return token


def _empty_result(config_path: str, summary: str) -> dict:
    result = {
        "schema_version": "1.0",
        "status": "BLOCKED",
        "passed": False,
        "timestamp_utc": _now_iso(),
        "config_path": config_path,
        "git_commit": None,
        "gates": [
            {
                "id": "config",
                "type": "config",
                "passed": False,
                "duration_ms": 0,
                "summary": summary,
                "details": {},
            }
        ],
        "sealed_files": {},
    }
    result["receipt_sha256"] = compute_receipt_sha256(result)
    result["receipt_path"] = None
    return result


def run_check(config_path: str | Path, receipt_path: str | Path | None = None) -> dict:
    """Run every gate, seal configured files, and optionally write a receipt.

    Status is CERTIFIED only when every gate passed and every seal path was readable.
    Unknown gate types, timeouts, missing artifacts, and secret matches are BLOCKED.
    """
    config_display = str(config_path)
    try:
        config = load_config(config_path)
    except (FileNotFoundError, ValueError, OSError) as exc:
        result = _empty_result(config_display, str(exc))
        return _finalize(result, receipt_path)

    path = Path(config_path)
    root = _resolve_root(path, config)
    gates_spec = config.get("gates")
    results: list[dict] = []
    if not isinstance(gates_spec, list):
        results.append({
            "id": "config",
            "type": "config",
            "passed": False,
            "duration_ms": 0,
            "summary": "gates must be a list",
            "details": {},
        })
    else:
        for index, spec in enumerate(gates_spec):
            results.append(_execute_gate(spec, index, root))

    seal_spec = config.get("seal_paths") or []
    if not isinstance(seal_spec, list) or not all(isinstance(item, str) for item in seal_spec):
        results.append({
            "id": "seal_paths",
            "type": "seal",
            "passed": False,
            "duration_ms": 0,
            "summary": "seal_paths must be a list of strings",
            "details": {},
        })
        sealed: dict[str, str] = {}
    else:
        sealed, seal_errors = _collect_sealed(root, seal_spec)
        if seal_errors:
            results.append({
                "id": "seal_paths",
                "type": "seal",
                "passed": False,
                "duration_ms": 0,
                "summary": "; ".join(seal_errors[:5]),
                "details": {"errors": seal_errors},
            })

    all_passed = all(item.get("passed") is True for item in results) if results else False
    # An explicit empty gate list with no seal errors is a deliberate pass.
    if isinstance(gates_spec, list) and len(gates_spec) == 0 and all(item.get("passed") is True for item in results):
        all_passed = True
    if not results and isinstance(gates_spec, list):
        all_passed = True

    result = {
        "schema_version": "1.0",
        "status": "CERTIFIED" if all_passed else "BLOCKED",
        "passed": all_passed,
        "timestamp_utc": _now_iso(),
        "config_path": str(path),
        "git_commit": _git_commit(root),
        "gates": results,
        "sealed_files": sealed,
    }
    return _finalize(result, receipt_path)


def _finalize(result: dict, receipt_path: str | Path | None) -> dict:
    result["receipt_sha256"] = compute_receipt_sha256(result)
    if receipt_path is None:
        result["receipt_path"] = None
        return result
    destination = Path(receipt_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    result["receipt_path"] = str(destination)
    # Hash excludes receipt_path and receipt_sha256, so writing the path does not change it.
    rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    destination.write_text(rendered, encoding="utf-8")
    return result


def file_sha256(path: Path) -> str:
    """Public alias used by tests and callers that already hold a path."""
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.stat().st_size == 0 else sha256_file(path)
