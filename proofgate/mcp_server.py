"""Stdlib JSON-RPC 2.0 stdio MCP server for ProofGate.

Imports of ``proofgate.config``, ``proofgate.gates``, and ``proofgate.receipt``
happen inside tool handlers so this module imports cleanly on its own.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from proofgate import __version__

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "proofgate", "version": __version__}

TOOL_CHECK = "proofgate_check"
TOOL_VERIFY = "proofgate_verify_receipt"
TOOL_INIT = "proofgate_init"

_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_INTERNAL_ERROR = -32603


def _schema_check() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["config_path"],
        "properties": {
            "config_path": {
                "type": "string",
                "minLength": 1,
                "description": "Path to the ProofGate config JSON (proofgate.json).",
            },
            "receipt_path": {
                "type": "string",
                "minLength": 1,
                "description": "Optional path where the SHA-256 receipt JSON is written.",
            },
        },
    }


def _schema_verify() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["receipt_path"],
        "properties": {
            "receipt_path": {
                "type": "string",
                "minLength": 1,
                "description": "Path to the receipt JSON to verify.",
            },
            "base_dir": {
                "type": "string",
                "minLength": 1,
                "description": "Optional directory receipts and artifacts are resolved against.",
            },
        },
    }


def _schema_init() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["target_dir"],
        "properties": {
            "target_dir": {
                "type": "string",
                "minLength": 1,
                "description": "Directory that receives the default ProofGate config.",
            },
            "filename": {
                "type": "string",
                "minLength": 1,
                "default": "proofgate.json",
                "description": "Config filename. Defaults to proofgate.json.",
            },
        },
    }


def _tool_specs() -> list[dict[str, Any]]:
    return [
        {
            "name": TOOL_CHECK,
            "description": (
                "Run ProofGate fail-closed release gates for a config file. "
                "Returns the check dict. Failures and exceptions are isError."
            ),
            "inputSchema": _schema_check(),
        },
        {
            "name": TOOL_VERIFY,
            "description": (
                "Recompute and verify a SHA-256 ProofGate receipt. "
                "Tamper or missing files fail closed."
            ),
            "inputSchema": _schema_verify(),
        },
        {
            "name": TOOL_INIT,
            "description": (
                "Write a default proofgate.json into target_dir via "
                "proofgate.config.create_default_config."
            ),
            "inputSchema": _schema_init(),
        },
    ]


def _json_text(payload: Any) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, default=str)


def _tool_result(payload: Any, is_error: bool) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": _json_text(payload)}],
        "isError": is_error,
    }


def _rpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _rpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": code, "message": message},
    }


def _is_notification(msg: dict[str, Any]) -> bool:
    if "id" not in msg:
        return True
    return msg.get("method") == "notifications/initialized"


def _require_object(value: Any, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        return f"{label} must be a JSON object"
    return None


def _require_string(args: dict[str, Any], key: str, required: bool) -> str | None:
    if key not in args:
        return f"missing required argument: {key}" if required else None
    value = args[key]
    if not isinstance(value, str) or not value.strip():
        return f"{key} must be a non-empty string"
    return None


def _reject_unknown(args: dict[str, Any], allowed: set[str]) -> str | None:
    extra = sorted(set(args) - allowed)
    if extra:
        return "unknown arguments: " + ", ".join(extra)
    return None


def _validate_check(args: dict[str, Any]) -> str | None:
    return (
        _reject_unknown(args, {"config_path", "receipt_path"})
        or _require_string(args, "config_path", True)
        or _require_string(args, "receipt_path", False)
    )


def _validate_verify(args: dict[str, Any]) -> str | None:
    return (
        _reject_unknown(args, {"receipt_path", "base_dir"})
        or _require_string(args, "receipt_path", True)
        or _require_string(args, "base_dir", False)
    )


def _validate_init(args: dict[str, Any]) -> str | None:
    return (
        _reject_unknown(args, {"target_dir", "filename"})
        or _require_string(args, "target_dir", True)
        or _require_string(args, "filename", False)
    )


def _result_is_failure(result: Any) -> bool:
    """Treat explicit negative gate results as fail-closed tool errors."""
    if not isinstance(result, dict):
        return False
    for key in ("ok", "passed", "valid", "verified", "success"):
        if key in result and result[key] is False:
            return True
    status = result.get("status")
    if isinstance(status, str) and status.lower() in {"fail", "failed", "error"}:
        return True
    return False


def _call_check(args: dict[str, Any]) -> Any:
    from proofgate.gates import run_check

    config_path = args["config_path"]
    receipt_path = args.get("receipt_path")
    return run_check(config_path, receipt_path=receipt_path)


def _call_verify(args: dict[str, Any]) -> Any:
    from proofgate.receipt import verify_receipt

    return verify_receipt(args["receipt_path"], base_dir=args.get("base_dir"))


def _call_init(args: dict[str, Any]) -> Any:
    from proofgate.config import create_default_config

    filename = args.get("filename", "proofgate.json")
    path = create_default_config(args["target_dir"], filename=filename)
    return {"config_path": str(path)}


_DISPATCH = {
    TOOL_CHECK: (_validate_check, _call_check),
    TOOL_VERIFY: (_validate_verify, _call_verify),
    TOOL_INIT: (_validate_init, _call_init),
}


def _tools_call(params: Any) -> dict[str, Any]:
    problem = _require_object(params, "params")
    if problem:
        return _tool_result({"error": problem}, True)
    assert isinstance(params, dict)
    name = params.get("name")
    if not isinstance(name, str) or not name:
        return _tool_result({"error": "tools/call requires a tool name"}, True)
    handler = _DISPATCH.get(name)
    if handler is None:
        return _tool_result({"error": f"unknown tool: {name}"}, True)
    arguments = params.get("arguments", {})
    arg_problem = _require_object(arguments, "arguments")
    if arg_problem:
        return _tool_result({"error": arg_problem}, True)
    validate, call = handler
    assert isinstance(arguments, dict)
    invalid = validate(arguments)
    if invalid:
        return _tool_result({"error": invalid, "tool": name}, True)
    try:
        result = call(arguments)
    except Exception as exc:
        return _tool_result(
            {
                "error": "tool failed closed",
                "tool": name,
                "exception": type(exc).__name__,
                "message": str(exc),
            },
            True,
        )
    return _tool_result(result, _result_is_failure(result))


def handle_request(msg: dict) -> dict | None:
    """Dispatch one JSON-RPC message. Notifications return None."""
    if not isinstance(msg, dict):
        return _rpc_error(None, _INVALID_REQUEST, "request must be a JSON object")
    method = msg.get("method")
    msg_id = msg.get("id")
    if not isinstance(method, str) or not method:
        if _is_notification(msg):
            return None
        return _rpc_error(msg_id, _INVALID_REQUEST, "method must be a string")
    if method == "notifications/initialized":
        return None
    if _is_notification(msg) and method != "initialize":
        return None

    params = msg.get("params")
    try:
        if method == "initialize":
            if params is not None and not isinstance(params, dict):
                return _rpc_error(msg_id, _INVALID_PARAMS, "params must be a JSON object")
            return _rpc_result(
                msg_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": dict(SERVER_INFO),
                    "capabilities": {"tools": {}},
                },
            )
        if method == "ping":
            return _rpc_result(msg_id, {})
        if method == "tools/list":
            if params is not None and not isinstance(params, dict):
                return _rpc_error(msg_id, _INVALID_PARAMS, "params must be a JSON object")
            return _rpc_result(msg_id, {"tools": _tool_specs()})
        if method == "tools/call":
            return _rpc_result(msg_id, _tools_call(params if params is not None else {}))
    except Exception as exc:
        return _rpc_error(msg_id, _INTERNAL_ERROR, f"internal error: {type(exc).__name__}")
    return _rpc_error(msg_id, _METHOD_NOT_FOUND, f"method not found: {method}")


def _write_message(out_stream: TextIO, payload: dict) -> None:
    out_stream.write(json.dumps(payload, separators=(",", ":"), default=str))
    out_stream.write("\n")
    out_stream.flush()


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    """Read newline-delimited JSON-RPC from stdin and write responses to stdout."""
    if in_stream is None:
        in_stream = sys.stdin
    if out_stream is None:
        out_stream = sys.stdout
    while True:
        line = in_stream.readline()
        if line == "":
            return 0
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            _write_message(out_stream, _rpc_error(None, _PARSE_ERROR, "Parse error"))
            continue
        if not isinstance(msg, dict):
            _write_message(
                out_stream,
                _rpc_error(None, _INVALID_REQUEST, "request must be a JSON object"),
            )
            continue
        try:
            response = handle_request(msg)
        except Exception as exc:
            response = _rpc_error(
                msg.get("id"),
                _INTERNAL_ERROR,
                f"internal error: {type(exc).__name__}",
            )
        if response is not None:
            _write_message(out_stream, response)


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
