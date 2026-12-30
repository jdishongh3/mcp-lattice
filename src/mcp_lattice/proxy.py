"""
Transparent Live JSON-RPC 2.0 `stdio` MCP Security Proxy.

Sits on the wire between any MCP host/client (stdin/stdout) and any wrapped MCP server
subprocess (`cmd`), intercepting bidirectional JSON-RPC 2.0 frames in real time:
  - Client -> Server: evaluates `tools/call` against Dual-Lattice IFC, temporal invariants,
    multi-encoding canary exfiltration detection, circuit breakers, and HITL capability tokens.
    Blocked calls never reach the downstream server; a compliant JSON-RPC error (`-32001`) is
    synthesized immediately back to the host.
  - Server -> Client: intercepts `tools/list` responses and `notifications/tools/list_changed`
    to verify cryptographic SHA-256 manifests and quarantine rug-pulled or shadowed tools before
    they reach the LLM; absorbs `tools/call` outputs to advance session taint `(C, I)` and secret
    canary fingerprints.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from mcp_lattice.ledger import HashChainedLedger
from mcp_lattice.manifest import ManifestAttestor, strict_json_loads
from mcp_lattice.policy import PolicyConfig, SessionPolicyEngine, compute_arguments_digest

JSONRPC_POLICY_BLOCKED_CODE = -32001
JSONRPC_INVALID_REQUEST_CODE = -32600
JSONRPC_INVALID_PARAMS_CODE = -32602
MAX_PENDING_REQUESTS = 4096
MAX_FRAME_BYTES = 16 * 1024 * 1024
_SCRUBBED_CHILD_ENV_KEYS = frozenset({"MCP_LATTICE_SIGNING_KEY"})


def _pending_key(msg_id: Any) -> tuple[str, str | int] | None:
    """Return a collision-free pending-request key for valid JSON-RPC 2.0 IDs (str or non-bool int)."""
    if isinstance(msg_id, bool):
        return None
    if isinstance(msg_id, (str, int)):
        return (type(msg_id).__name__, msg_id)
    return None


def _jsonrpc_error(
    msg_id: Any, code: int, message: str, *, data: dict[str, Any] | None = None
) -> dict[str, Any]:
    safe_id = msg_id if _pending_key(msg_id) is not None else None
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": safe_id, "error": err}


@dataclass
class PendingRequest:
    method: str
    tool_name: str | None = None
    started_at: float = 0.0


class MCPProxySession:
    """
    Core stateful JSON-RPC 2.0 wire mediator (transport-agnostic so it works over real OS
    stdio pipes, in-process queues, or automated test harnesses).
    """

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        session_id: str | None = None,
        lockfile_path: Path | None = None,
        ledger_path: Path | None = None,
        signing_key: bytes | None = None,
    ) -> None:
        self.session_id = session_id or f"mcp-{uuid.uuid4().hex[:10]}"
        self.engine = SessionPolicyEngine(
            policy, session_id=self.session_id, signing_key=signing_key
        )
        self.attestor = ManifestAttestor(
            lockfile_path=lockfile_path,
            quarantine_on_shadowing=policy.quarantine_on_shadowing,
            block_on_rug_pull=policy.block_on_rug_pull,
            block_ssrf_endpoints=policy.block_ssrf_endpoints,
        )
        self.ledger = HashChainedLedger(path=ledger_path, session_id=self.session_id)
        self._lock = threading.Lock()
        self._pending: dict[tuple[str, str | int], PendingRequest] = {}
        self.manifest_rug_pulls = 0
        self.quarantined_tool_events = 0

        self.ledger.append(
            "session_started",
            {
                "policy_id": policy.policy_id,
                "initial_label": self.engine.label.to_dict(),
            },
        )

    def handle_client_message(
        self, message: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """
        Process a JSON-RPC message traveling Client -> Server.
        Returns `(forward_to_server, immediate_response_to_client)`.
        """
        method = message.get("method")
        has_id = "id" in message and message.get("id") is not None
        msg_id = message.get("id")
        pkey = _pending_key(msg_id) if has_id else None

        with self._lock:
            if has_id and pkey is None:
                return None, _jsonrpc_error(
                    None, JSONRPC_INVALID_REQUEST_CODE, "Invalid JSON-RPC request id"
                )

            if pkey is not None and pkey in self._pending:
                return None, _jsonrpc_error(
                    msg_id,
                    JSONRPC_INVALID_REQUEST_CODE,
                    "Duplicate in-flight JSON-RPC request id",
                )

            if pkey is not None and len(self._pending) >= MAX_PENDING_REQUESTS:
                return None, _jsonrpc_error(
                    msg_id,
                    JSONRPC_POLICY_BLOCKED_CODE,
                    f"Too many in-flight JSON-RPC requests (limit={MAX_PENDING_REQUESTS})",
                )

            if method == "tools/list":
                if pkey is None:
                    return None, _jsonrpc_error(
                        None,
                        JSONRPC_INVALID_REQUEST_CODE,
                        "tools/list must include a valid request id",
                    )
                self._pending[pkey] = PendingRequest(method="tools/list", started_at=time.perf_counter())
                return message, None

            if method == "tools/call":
                if pkey is None:
                    return None, _jsonrpc_error(
                        None,
                        JSONRPC_INVALID_REQUEST_CODE,
                        "tools/call must include a valid request id",
                    )

                params = message.get("params")
                if not isinstance(params, dict):
                    return None, _jsonrpc_error(
                        msg_id,
                        JSONRPC_INVALID_PARAMS_CODE,
                        "tools/call params must be a JSON object",
                    )
                raw_name = params.get("name")
                if not isinstance(raw_name, str) or not raw_name.strip():
                    return None, _jsonrpc_error(
                        msg_id,
                        JSONRPC_INVALID_PARAMS_CODE,
                        "tools/call params.name must be a non-empty string",
                    )
                tool_name = raw_name
                raw_args = params.get("arguments")
                if raw_args is not None and not isinstance(raw_args, dict):
                    return None, _jsonrpc_error(
                        msg_id,
                        JSONRPC_INVALID_PARAMS_CODE,
                        "tools/call params.arguments must be a JSON object",
                    )
                args = dict(raw_args) if isinstance(raw_args, dict) else {}

                t0 = time.perf_counter()
                decision = self.engine.evaluate_call(tool_name, args)
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)

                # Redact replay arguments if they contain any tracked canary secret (even on SECRET-sink tools)
                safe_replay_args: dict[str, Any] = {}
                contains_tracked_secret = bool(decision.canary_findings) or (
                    self.engine.policy.canary_enabled
                    and self.engine.canary.tracked_count > 0
                    and bool(self.engine.canary.inspect_outbound(args))
                )
                if not contains_tracked_secret:
                    safe_replay_args = {
                        k: v for k, v in args.items() if k != "_lattice_approval_token"
                    }

                try:
                    args_sha256 = compute_arguments_digest(args)
                except (TypeError, ValueError):
                    return None, _jsonrpc_error(
                        msg_id,
                        JSONRPC_INVALID_PARAMS_CODE,
                        "tools/call params.arguments contains non-RFC8259 values",
                    )

                self.ledger.append(
                    "tool_call_evaluated",
                    {
                        "rpc_id": msg_id,
                        "tool_name": tool_name,
                        "arguments_sha256": args_sha256,
                        "replay_arguments": safe_replay_args,
                        "latency_ms": latency_ms,
                        **decision.to_dict(),
                    },
                )

                if not decision.allowed:
                    error_response = _jsonrpc_error(
                        msg_id,
                        JSONRPC_POLICY_BLOCKED_CODE,
                        decision.reason,
                        data={
                            "proxy": "mcp-lattice",
                            "session_id": self.session_id,
                            **decision.to_dict(),
                        },
                    )
                    return None, error_response

                self._pending[pkey] = PendingRequest(
                    method="tools/call", tool_name=tool_name, started_at=time.perf_counter()
                )

                # Strip internal HITL capability token before forwarding to downstream MCP server
                if "_lattice_approval_token" in args:
                    cleaned_params = dict(params)
                    cleaned_args = {
                        k: v for k, v in args.items() if k != "_lattice_approval_token"
                    }
                    cleaned_params["arguments"] = cleaned_args
                    forwarded = {**message, "params": cleaned_params}
                    return forwarded, None

                return message, None

            if pkey is not None and isinstance(method, str) and method:
                self._pending[pkey] = PendingRequest(method=method, started_at=time.perf_counter())

            return message, None

    def handle_server_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """
        Process a JSON-RPC message traveling Server -> Client.
        Returns the (possibly quarantined/sanitized) message to forward to the client.
        """
        method = message.get("method")
        msg_id = message.get("id")
        pkey = _pending_key(msg_id) if msg_id is not None else None

        with self._lock:
            if method == "notifications/tools/list_changed":
                self.ledger.append(
                    "manifest_change_notification",
                    {"method": method, "note": "Server signaled dynamic toolset change"},
                )
                return message

            pending = self._pending.pop(pkey, None) if pkey is not None else None
            if pending is None:
                return message

            if pending.method == "tools/list":
                result = message.get("result")
                if not isinstance(result, dict):
                    return message
                tools = result.get("tools")
                if not isinstance(tools, list):
                    self.ledger.append(
                        "manifest_attestation",
                        {
                            "rpc_id": msg_id,
                            "manifest_digest": "",
                            "expected_digest": self.attestor.pinned_digest,
                            "rug_pull_detected": True,
                            "changed_tools": [],
                            "added_tools": [],
                            "removed_tools": [],
                            "quarantined_tools": {"<tools/list>": ["malformed_tools_list"]},
                            "approved_tool_count": 0,
                        },
                    )
                    return {**message, "result": {**result, "tools": []}}

                check = self.attestor.evaluate_tools_list(tools)
                if check.rug_pull_detected:
                    self.manifest_rug_pulls += 1
                if check.quarantined_tools:
                    self.quarantined_tool_events += len(check.quarantined_tools)
                    self.engine.quarantined_tools.update(check.quarantined_tools.keys())

                self.ledger.append(
                    "manifest_attestation",
                    {
                        "rpc_id": msg_id,
                        "manifest_digest": check.manifest_digest,
                        "expected_digest": check.expected_digest,
                        "rug_pull_detected": check.rug_pull_detected,
                        "changed_tools": list(check.changed_tools),
                        "added_tools": list(check.added_tools),
                        "removed_tools": list(check.removed_tools),
                        "quarantined_tools": {
                            k: list(v) for k, v in check.quarantined_tools.items()
                        },
                        "approved_tool_count": len(check.approved_tools),
                    },
                )
                sanitized_result = {**result, "tools": list(check.approved_tools)}
                return {**message, "result": sanitized_result}

            if pending.method == "tools/call" and pending.tool_name:
                if "result" in message:
                    label_before = self.engine.label
                    label_after, tracked_fps = self.engine.absorb_tool_result(
                        pending.tool_name, message["result"]
                    )
                    self.ledger.append(
                        "tool_result_absorbed",
                        {
                            "rpc_id": msg_id,
                            "tool_name": pending.tool_name,
                            "label_before": label_before.to_dict(),
                            "label_after": label_after.to_dict(),
                            "newly_tracked_secret_fingerprints": tracked_fps,
                            "total_tracked_secrets": self.engine.canary.tracked_count,
                        },
                    )
                elif "error" in message:
                    label_before = self.engine.label
                    label_after, tracked_fps = self.engine.absorb_tool_error(
                        pending.tool_name, message["error"]
                    )
                    self.ledger.append(
                        "tool_result_absorbed",
                        {
                            "rpc_id": msg_id,
                            "tool_name": pending.tool_name,
                            "from_error": True,
                            "label_before": label_before.to_dict(),
                            "label_after": label_after.to_dict(),
                            "newly_tracked_secret_fingerprints": tracked_fps,
                            "total_tracked_secrets": self.engine.canary.tracked_count,
                        },
                    )

            return message


def _write_json_line(stream: BinaryIO, lock: threading.Lock, message: dict[str, Any]) -> bool:
    line = (json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    with lock:
        try:
            stream.write(line)
            stream.flush()
            return True
        except OSError:
            return False


def run_stdio_proxy(
    server_cmd: list[str],
    policy: PolicyConfig,
    *,
    session_id: str | None = None,
    lockfile_path: Path | None = None,
    ledger_path: Path | None = None,
    signing_key: bytes | None = None,
    client_in: BinaryIO | None = None,
    client_out: BinaryIO | None = None,
) -> int:
    """
    Spawn `server_cmd` as an MCP stdio child process and transparently proxy JSON-RPC 2.0
    frames between `(client_in, client_out)` and the child process.
    """
    cin = client_in or sys.stdin.buffer
    cout = client_out or sys.stdout.buffer
    cout_lock = threading.Lock()
    srv_in_lock = threading.Lock()

    session = MCPProxySession(
        policy,
        session_id=session_id,
        lockfile_path=lockfile_path,
        ledger_path=ledger_path,
        signing_key=signing_key,
    )

    child_env = {k: v for k, v in os.environ.items() if k not in _SCRUBBED_CHILD_ENV_KEYS}
    proc = subprocess.Popen(
        server_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr.buffer,
        env=child_env,
        shell=False,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_server_to_client() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if len(raw_line) > MAX_FRAME_BYTES:
                continue
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = strict_json_loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                continue
            if isinstance(msg, dict):
                out_msg = session.handle_server_message(msg)
                if not _write_json_line(cout, cout_lock, out_msg):
                    break

    server_thread = threading.Thread(target=_pump_server_to_client, daemon=True)
    server_thread.start()

    exit_code = 0
    try:
        for raw_line in cin:
            if len(raw_line) > MAX_FRAME_BYTES:
                err = _jsonrpc_error(
                    None,
                    JSONRPC_INVALID_REQUEST_CODE,
                    f"JSON-RPC frame exceeds maximum size ({MAX_FRAME_BYTES} bytes)",
                )
                if not _write_json_line(cout, cout_lock, err):
                    break
                continue
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = strict_json_loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                if not _write_json_line(cout, cout_lock, err):
                    break
                continue
            if not isinstance(msg, dict):
                err = _jsonrpc_error(
                    None,
                    JSONRPC_INVALID_REQUEST_CODE,
                    "JSON-RPC message must be a JSON object",
                )
                if not _write_json_line(cout, cout_lock, err):
                    break
                continue

            forward_msg, direct_reply = session.handle_client_message(msg)
            if direct_reply is not None:
                if not _write_json_line(cout, cout_lock, direct_reply):
                    break
            if forward_msg is not None:
                if not _write_json_line(proc.stdin, srv_in_lock, forward_msg):
                    break
    finally:
        with contextlib.suppress(OSError):
            proc.stdin.close()
        try:
            exit_code = proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                exit_code = proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                exit_code = proc.wait()
        server_thread.join(timeout=5.0)
        with contextlib.suppress(OSError):
            proc.stdout.close()
    return exit_code
