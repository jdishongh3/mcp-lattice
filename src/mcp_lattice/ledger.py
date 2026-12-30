"""
Tamper-Evident SHA-256 Hash-Chained Forensic Flight Recorder & Counterfactual Policy Replay.

Every intercepted MCP frame, manifest attestation, lattice transition, canary detection, and
policy decision is appended as a JSONL record cryptographically linked to the previous entry:

    entry_hash = SHA256(canonical_json({seq, ts, session_id, event_type, payload, prev_hash}))

Supports:
  - Offline cryptographic integrity verification (`verify_ledger`) detecting any inserted,
    deleted, reordered, or edited line.
  - Counterfactual policy simulation (`replay_ledger`) evaluating a historical recorded
    trajectory against a *new* candidate policy to measure regressions or newly blocked attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp_lattice.manifest import canonical_json_bytes, strict_json_loads
from mcp_lattice.policy import (
    PolicyConfig,
    SessionPolicyEngine,
    compute_arguments_digest,
    mint_hitl_token,
)

GENESIS_HASH = "0" * 64
_REQUIRED_LEDGER_FIELDS = frozenset(
    {"seq", "ts", "session_id", "event_type", "payload", "prev_hash", "entry_hash"}
)


@dataclass(frozen=True)
class LedgerVerificationResult:
    valid: bool
    total_entries: int
    head_hash: str
    error: str | None = None
    corrupted_seq: int | None = None


@dataclass(frozen=True)
class ReplayDiffEntry:
    seq: int
    tool_name: str
    original_allowed: bool
    replayed_allowed: bool
    replayed_violations: tuple[str, ...]


@dataclass(frozen=True)
class ReplayReport:
    policy_id: str
    total_tool_calls: int
    originally_allowed: int
    originally_blocked: int
    replayed_allowed: int
    replayed_blocked: int
    divergences: tuple[ReplayDiffEntry, ...]


def compute_entry_hash(record_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(record_without_hash)).hexdigest()


class HashChainedLedger:
    """Thread-safe append-only SHA-256 hash-chained JSONL forensic recorder."""

    def __init__(self, path: Path | None = None, *, session_id: str = "default-session") -> None:
        self.path = path
        self.session_id = session_id
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._entries: list[dict[str, Any]] = []

        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text("", encoding="utf-8")

    @property
    def entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._entries)

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._prev_hash

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            next_seq = self._seq + 1
            body = {
                "seq": next_seq,
                "ts": round(time.time(), 6),
                "session_id": self.session_id,
                "event_type": event_type,
                "payload": payload,
                "prev_hash": self._prev_hash,
            }
            entry_hash = compute_entry_hash(body)
            record = {**body, "entry_hash": entry_hash}
            serialized_line = (
                json.dumps(
                    record,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                + "\n"
            )
            if self.path is not None:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(serialized_line)
                    fh.flush()
            self._seq = next_seq
            self._prev_hash = entry_hash
            self._entries.append(record)
            return record


def load_ledger(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = strict_json_loads(stripped)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Malformed JSON at line {line_no}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"Ledger record at line {line_no} must be a JSON object")
        records.append(parsed)
    return records


def verify_ledger_entries(entries: list[dict[str, Any]]) -> LedgerVerificationResult:
    """Verify cryptographic hash-chain continuity across an in-memory list of ledger entries."""
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Invalid non-object ledger record at entry {idx}",
                corrupted_seq=idx,
            )
        missing = _REQUIRED_LEDGER_FIELDS - entry.keys()
        if missing:
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Missing required ledger fields at entry {idx}: {sorted(missing)}",
                corrupted_seq=idx,
            )
        if (
            not isinstance(entry.get("session_id"), str)
            or not isinstance(entry.get("event_type"), str)
            or not isinstance(entry.get("payload"), dict)
        ):
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Invalid field types at entry {idx}",
                corrupted_seq=idx,
            )
        seq = entry.get("seq")
        if type(seq) is not int or seq != idx:
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Sequence gap or reorder at entry {idx}: found seq={seq!r}",
                corrupted_seq=idx,
            )
        prev_hash = entry.get("prev_hash")
        if not isinstance(prev_hash, str) or not hmac.compare_digest(prev_hash, expected_prev):
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Broken prev_hash link at seq={idx}",
                corrupted_seq=idx,
            )
        recorded_hash = entry.get("entry_hash")
        if not isinstance(recorded_hash, str):
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Invalid entry_hash type at seq={idx}",
                corrupted_seq=idx,
            )
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        try:
            recomputed = compute_entry_hash(body)
        except (TypeError, ValueError) as exc:
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Uncanonicalizable ledger record at seq={idx}: {exc}",
                corrupted_seq=idx,
            )
        if not hmac.compare_digest(recorded_hash, recomputed):
            return LedgerVerificationResult(
                valid=False,
                total_entries=len(entries),
                head_hash=expected_prev,
                error=f"Hash mismatch (tampering detected) at seq={idx}",
                corrupted_seq=idx,
            )
        expected_prev = recomputed

    return LedgerVerificationResult(
        valid=True,
        total_entries=len(entries),
        head_hash=expected_prev,
    )


def verify_ledger_file(path: Path) -> LedgerVerificationResult:
    try:
        entries = load_ledger(path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return LedgerVerificationResult(
            valid=False,
            total_entries=0,
            head_hash=GENESIS_HASH,
            error=str(exc),
            corrupted_seq=1,
        )
    return verify_ledger_entries(entries)


def replay_ledger(
    entries: list[dict[str, Any]],
    candidate_policy: PolicyConfig,
    *,
    signing_key: bytes | None = None,
    preserve_hitl_approvals: bool = True,
) -> ReplayReport:
    """
    Counterfactually replay recorded tool calls and responses through `candidate_policy`
    to evaluate how a stricter or updated policy would have behaved on real past traces.

    When `preserve_hitl_approvals` is True, historically HITL-verified calls whose
    recorded `replay_arguments` match their logged `arguments_sha256` receive a freshly
    bound ephemeral replay token so identical policies produce zero false divergences
    while stricter budgets, temporal prerequisites, or quarantines still report diffs.
    """
    session_id = str(entries[0].get("session_id", "replay-session")) if entries else "replay-session"
    effective_key = secrets.token_bytes(32) if signing_key is None else signing_key
    engine = SessionPolicyEngine(candidate_policy, session_id=session_id, signing_key=effective_key)

    total_calls = 0
    orig_allowed = 0
    orig_blocked = 0
    rep_allowed = 0
    rep_blocked = 0
    divergences: list[ReplayDiffEntry] = []
    allowed_rpc_ids: set[tuple[type, Any]] = set()
    blocked_rpc_ids: set[tuple[type, Any]] = set()

    for entry in entries:
        etype = entry.get("event_type")
        payload = entry.get("payload") or {}

        if etype == "manifest_attestation":
            quarantined = payload.get("quarantined_tools") or {}
            if isinstance(quarantined, dict):
                engine.quarantined_tools.update(quarantined.keys())

        elif etype == "tool_call_evaluated":
            total_calls += 1
            tool_name = str(payload.get("tool_name", ""))
            raw_args = payload.get("replay_arguments")
            args = dict(raw_args) if isinstance(raw_args, dict) else {}
            was_allowed = bool(payload.get("allowed", False))
            if was_allowed:
                orig_allowed += 1
            else:
                orig_blocked += 1

            if (
                preserve_hitl_approvals
                and payload.get("hitl_verified") is True
                and isinstance(payload.get("arguments_sha256"), str)
                and hmac.compare_digest(
                    compute_arguments_digest(args), payload["arguments_sha256"]
                )
            ):
                args["_lattice_approval_token"] = mint_hitl_token(
                    signing_key=effective_key,
                    session_id=session_id,
                    tool_name=tool_name,
                    arguments=args,
                )

            decision = engine.evaluate_call(tool_name, args)
            rpc_id = payload.get("rpc_id")
            if rpc_id is not None:
                rpc_key = (type(rpc_id), rpc_id)
                if decision.allowed:
                    allowed_rpc_ids.add(rpc_key)
                else:
                    blocked_rpc_ids.add(rpc_key)

            if decision.allowed:
                rep_allowed += 1
            else:
                rep_blocked += 1

            if decision.allowed != was_allowed:
                divergences.append(
                    ReplayDiffEntry(
                        seq=int(entry.get("seq", 0)),
                        tool_name=tool_name,
                        original_allowed=was_allowed,
                        replayed_allowed=decision.allowed,
                        replayed_violations=decision.violations,
                    )
                )

        elif etype == "tool_result_absorbed":
            rpc_id = payload.get("rpc_id")
            if rpc_id is not None:
                rpc_key = (type(rpc_id), rpc_id)
                if rpc_key in blocked_rpc_ids and rpc_key not in allowed_rpc_ids:
                    continue
            tool_name = str(payload.get("tool_name", ""))
            # Preserve lattice taint transitions during counterfactual replay
            if payload.get("from_error"):
                engine.absorb_tool_error(tool_name, payload.get("synthetic_canary_markers") or {})
            else:
                engine.absorb_tool_result(tool_name, payload.get("synthetic_canary_markers") or {})

    return ReplayReport(
        policy_id=candidate_policy.policy_id,
        total_tool_calls=total_calls,
        originally_allowed=orig_allowed,
        originally_blocked=orig_blocked,
        replayed_allowed=rep_allowed,
        replayed_blocked=rep_blocked,
        divergences=tuple(divergences),
    )
