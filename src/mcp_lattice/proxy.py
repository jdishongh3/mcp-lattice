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

import json
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from mcp_lattice.ledger import HashChainedLedger
from mcp_lattice.manifest import ManifestAttestor
from mcp_lattice.policy import PolicyConfig, SessionPolicyEngine, compute_arguments_digest

JSONRPC_POLICY_BLOCKED_CODE = -32001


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
        signing_key: bytes = b"mcp-lattice-ephemeral-signing-key-32b!",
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
        self._pending: dict[Any, PendingRequest] = {}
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
        msg_id = message.get("id")

        with self._lock:
            if method == "tools/list" and msg_id is not None:
                self._pending[msg_id] = PendingRequest(method="tools/list", started_at=time.perf_counter())
                return message, None

            if method == "tools/call":
                params = message.get("params") or {}
                tool_name = str(params.get("name", ""))
                raw_args = params.get("arguments")
                args = dict(raw_args) if isinstance(raw_args, dict) else {}

                t0 = time.perf_counter()
                decision = self.engine.evaluate_call(tool_name, args)
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)

                # Redact any argument fields that tripped canary exfiltration so the ledger never leaks secrets
                safe_replay_args: dict[str, Any] = {}
                if not decision.canary_findings:
                    safe_replay_args = {
                        k: v for k, v in args.items() if k != "_lattice_approval_token"
                    }

                self.ledger.append(
                    "tool_call_evaluated",
                    {
                        "rpc_id": msg_id,
                        "tool_name": tool_name,
                        "arguments_sha256": compute_arguments_digest(args),
                        "replay_arguments": safe_replay_args,
                        "latency_ms": latency_ms,
                        **decision.to_dict(),
                    },
                )

                if not decision.allowed:
                    error_response = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": JSONRPC_POLICY_BLOCKED_CODE,
                            "message": decision.reason,
                            "data": {
                                "proxy": "mcp-lattice",
                                "session_id": self.session_id,
                                **decision.to_dict(),
                            },
                        },
                    }
                    return None, error_response

                if msg_id is not None:
                    self._pending[msg_id] = PendingRequest(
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

            if msg_id is not None and method:
                self._pending[msg_id] = PendingRequest(method=str(method), started_at=time.perf_counter())

            return message, None

    def handle_server_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """
        Process a JSON-RPC message traveling Server -> Client.
        Returns the (possibly quarantined/sanitized) message to forward to the client.
        """
        method = message.get("method")
        msg_id = message.get("id")

        with self._lock:
            if method == "notifications/tools/list_changed":
                self.ledger.append(
                    "manifest_change_notification",
                    {"method": method, "note": "Server signaled dynamic toolset change"},
                )
                return message

            pending = self._pending.pop(msg_id, None) if msg_id is not None else None
            if pending is None:
                return message

            result = message.get("result")
            if not isinstance(result, dict):
                return message

            if pending.method == "tools/list":
                tools = result.get("tools")
                if isinstance(tools, list):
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
                label_before = self.engine.label
                label_after, tracked_fps = self.engine.absorb_tool_result(
                    pending.tool_name, result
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

            return message


def _write_json_line(stream: BinaryIO, lock: threading.Lock, message: dict[str, Any]) -> None:
    line = (json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    with lock:
        stream.write(line)
        stream.flush()


def run_stdio_proxy(
    server_cmd: list[str],
    policy: PolicyConfig,
    *,
    session_id: str | None = None,
    lockfile_path: Path | None = None,
    ledger_path: Path | None = None,
    signing_key: bytes = b"mcp-lattice-ephemeral-signing-key-32b!",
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

    proc = subprocess.Popen(
        server_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr.buffer,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_server_to_client() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"))
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict):
                out_msg = session.handle_server_message(msg)
                _write_json_line(cout, cout_lock, out_msg)

    server_thread = threading.Thread(target=_pump_server_to_client, daemon=True)
    server_thread.start()

    exit_code = 0
    try:
        for raw_line in cin:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped.decode("utf-8"))
            except json.JSONDecodeError:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
                _write_json_line(cout, cout_lock, err)
                continue
            if not isinstance(msg, dict):
                continue

            forward_msg, direct_reply = session.handle_client_message(msg)
            if direct_reply is not None:
                _write_json_line(cout, cout_lock, direct_reply)
            if forward_msg is not None:
                _write_json_line(proc.stdin, srv_in_lock, forward_msg)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        server_thread.join(timeout=5.0)
        try:
            exit_code = proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            exit_code = proc.wait()
        try:
            proc.stdout.close()
        except OSError:
            pass
    return exit_code
