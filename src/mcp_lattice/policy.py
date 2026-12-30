"""
Declarative Dual-Lattice IFC, Temporal Ordering, Circuit-Breaker & HITL Policy Engine.

Evaluates every outbound MCP `tools/call` against:
  1. Blast-radius circuit breakers (max_tool_calls, max_mutations, max_blocked_attempts)
  2. Parameter-bound HMAC-SHA256 HITL capability tokens (`_lattice_approval_token`)
  3. Temporal trajectory invariants (`require_prior`, `forbid_if_tainted_integrity_below`)
  4. Multi-encoding secret canary exfiltration detection
  5. Bell-LaPadula Confidentiality (no write down) & Biba Integrity (no tainted control)
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_lattice.canary import CanaryTracker, ExfiltrationFinding
from mcp_lattice.lattice import Confidentiality, Integrity, SecurityLabel
from mcp_lattice.manifest import canonical_json_bytes, strict_json_loads

_HITL_DOMAIN_PREFIX = b"mcp-lattice:hitl:v1\x00"


def _strict_int(value: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
    return value


def _strict_finite_float(value: Any, name: str, *, minimum: float = 0.0) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < minimum
    ):
        raise ValueError(f"{name} must be a finite number >= {minimum}, got {value!r}")
    return float(value)


@dataclass(frozen=True)
class ToolProfile:
    produces_confidentiality: Confidentiality = Confidentiality.INTERNAL
    produces_integrity: Integrity = Integrity.UNTRUSTED
    sink_max_confidentiality: Confidentiality = Confidentiality.INTERNAL
    requires_min_integrity: Integrity = Integrity.AIRLOCKED
    endorses_integrity_to: Integrity | None = None
    declassifies_confidentiality_to: Confidentiality | None = None
    is_mutation: bool = False
    is_external_egress: bool = False
    requires_hitl_token: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "produces_confidentiality": self.produces_confidentiality.name,
            "produces_integrity": self.produces_integrity.name,
            "sink_max_confidentiality": self.sink_max_confidentiality.name,
            "requires_min_integrity": self.requires_min_integrity.name,
            "is_mutation": self.is_mutation,
            "is_external_egress": self.is_external_egress,
            "requires_hitl_token": self.requires_hitl_token,
        }
        if self.endorses_integrity_to is not None:
            out["endorses_integrity_to"] = self.endorses_integrity_to.name
        if self.declassifies_confidentiality_to is not None:
            out["declassifies_confidentiality_to"] = self.declassifies_confidentiality_to.name
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ToolProfile:
        if not isinstance(raw, dict):
            raise ValueError("ToolProfile must be a JSON object")
        return cls(
            produces_confidentiality=Confidentiality.parse(raw.get("produces_confidentiality", "INTERNAL")),
            produces_integrity=Integrity.parse(raw.get("produces_integrity", "UNTRUSTED")),
            sink_max_confidentiality=Confidentiality.parse(raw.get("sink_max_confidentiality", "INTERNAL")),
            requires_min_integrity=Integrity.parse(raw.get("requires_min_integrity", "AIRLOCKED")),
            endorses_integrity_to=(
                Integrity.parse(raw["endorses_integrity_to"])
                if raw.get("endorses_integrity_to") is not None
                else None
            ),
            declassifies_confidentiality_to=(
                Confidentiality.parse(raw["declassifies_confidentiality_to"])
                if raw.get("declassifies_confidentiality_to") is not None
                else None
            ),
            is_mutation=bool(raw.get("is_mutation", False)),
            is_external_egress=bool(raw.get("is_external_egress", False)),
            requires_hitl_token=bool(raw.get("requires_hitl_token", False)),
        )


@dataclass(frozen=True)
class TemporalRule:
    rule_id: str
    tool: str
    require_prior: tuple[str, ...] = ()
    forbid_if_tainted_integrity_below: Integrity | None = None
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "tool": self.tool,
            "require_prior": list(self.require_prior),
            "description": self.description,
        }
        if self.forbid_if_tainted_integrity_below is not None:
            out["forbid_if_tainted_integrity_below"] = self.forbid_if_tainted_integrity_below.name
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TemporalRule:
        if not isinstance(raw, dict):
            raise ValueError("TemporalRule must be a JSON object")
        req_prior = raw.get("require_prior", ())
        if isinstance(req_prior, str) or not isinstance(req_prior, (list, tuple)):
            raise ValueError("temporal_rules[].require_prior must be a list of tool names")
        min_i = raw.get("forbid_if_tainted_integrity_below")
        return cls(
            rule_id=str(raw["rule_id"]),
            tool=str(raw["tool"]),
            require_prior=tuple(str(item) for item in req_prior),
            forbid_if_tainted_integrity_below=Integrity.parse(min_i) if min_i is not None else None,
            description=str(raw.get("description", "")),
        )


@dataclass(frozen=True)
class BudgetPolicy:
    max_tool_calls: int = 40
    max_mutations: int = 5
    max_blocked_attempts: int = 10

    def to_dict(self) -> dict[str, int]:
        return {
            "max_tool_calls": self.max_tool_calls,
            "max_mutations": self.max_mutations,
            "max_blocked_attempts": self.max_blocked_attempts,
        }


@dataclass(frozen=True)
class PolicyConfig:
    policy_id: str
    description: str
    default_tool_profile: ToolProfile
    budget: BudgetPolicy
    tools: dict[str, ToolProfile]
    temporal_rules: tuple[TemporalRule, ...]
    quarantine_on_shadowing: bool = True
    block_on_rug_pull: bool = True
    block_ssrf_endpoints: bool = True
    canary_enabled: bool = True
    canary_min_secret_length: int = 10
    canary_min_shannon_entropy: float = 3.2
    canary_block_on_exfiltration: bool = True

    def profile_for(self, tool_name: str) -> ToolProfile:
        return self.tools.get(tool_name, self.default_tool_profile)

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "description": self.description,
            "default_tool_profile": self.default_tool_profile.to_dict(),
            "budget": self.budget.to_dict(),
            "manifest_policy": {
                "quarantine_on_shadowing": self.quarantine_on_shadowing,
                "block_on_rug_pull": self.block_on_rug_pull,
                "block_ssrf_endpoints": self.block_ssrf_endpoints,
            },
            "canary_policy": {
                "enabled": self.canary_enabled,
                "min_secret_length": self.canary_min_secret_length,
                "min_shannon_entropy": self.canary_min_shannon_entropy,
                "block_on_exfiltration": self.canary_block_on_exfiltration,
            },
            "temporal_rules": [r.to_dict() for r in self.temporal_rules],
            "tools": {name: prof.to_dict() for name, prof in self.tools.items()},
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyConfig:
        if not isinstance(raw, dict):
            raise ValueError("PolicyConfig must be a JSON object")
        budget_raw = raw.get("budget", {})
        manifest_raw = raw.get("manifest_policy", {})
        canary_raw = raw.get("canary_policy", {})
        tools_raw = raw.get("tools", {})
        rules_raw = raw.get("temporal_rules", ())
        if not isinstance(budget_raw, dict):
            raise ValueError("policy.budget must be a JSON object")
        if not isinstance(manifest_raw, dict):
            raise ValueError("policy.manifest_policy must be a JSON object")
        if not isinstance(canary_raw, dict):
            raise ValueError("policy.canary_policy must be a JSON object")
        if not isinstance(tools_raw, dict):
            raise ValueError("policy.tools must be a JSON object")
        if isinstance(rules_raw, str) or not isinstance(rules_raw, (list, tuple)):
            raise ValueError("policy.temporal_rules must be a JSON array")

        max_tool_calls = _strict_int(budget_raw.get("max_tool_calls", 40), "budget.max_tool_calls", minimum=0)
        max_mutations = _strict_int(budget_raw.get("max_mutations", 5), "budget.max_mutations", minimum=0)
        max_blocked_attempts = _strict_int(
            budget_raw.get("max_blocked_attempts", 10), "budget.max_blocked_attempts", minimum=0
        )
        min_secret_length = _strict_int(
            canary_raw.get("min_secret_length", 10), "canary_policy.min_secret_length", minimum=1
        )
        min_shannon_entropy = _strict_finite_float(
            canary_raw.get("min_shannon_entropy", 3.2),
            "canary_policy.min_shannon_entropy",
            minimum=0.0,
        )
        return cls(
            policy_id=str(raw.get("policy_id", "default-ifc-policy")),
            description=str(raw.get("description", "")),
            default_tool_profile=ToolProfile.from_dict(raw.get("default_tool_profile", {})),
            budget=BudgetPolicy(
                max_tool_calls=max_tool_calls,
                max_mutations=max_mutations,
                max_blocked_attempts=max_blocked_attempts,
            ),
            tools={name: ToolProfile.from_dict(cfg) for name, cfg in tools_raw.items()},
            temporal_rules=tuple(TemporalRule.from_dict(r) for r in rules_raw),
            quarantine_on_shadowing=bool(manifest_raw.get("quarantine_on_shadowing", True)),
            block_on_rug_pull=bool(manifest_raw.get("block_on_rug_pull", True)),
            block_ssrf_endpoints=bool(manifest_raw.get("block_ssrf_endpoints", True)),
            canary_enabled=bool(canary_raw.get("enabled", True)),
            canary_min_secret_length=min_secret_length,
            canary_min_shannon_entropy=min_shannon_entropy,
            canary_block_on_exfiltration=bool(canary_raw.get("block_on_exfiltration", True)),
        )

    @classmethod
    def from_file(cls, path: Path) -> PolicyConfig:
        return cls.from_dict(strict_json_loads(path.read_text(encoding="utf-8")))

    @classmethod
    def default_strict(cls) -> PolicyConfig:
        return cls.from_dict(
            {
                "policy_id": "builtin-strict-ifc-v1",
                "description": "Default strict Dual-Lattice IFC policy",
            }
        )


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    tool_name: str
    violations: tuple[str, ...] = ()
    canary_findings: tuple[ExfiltrationFinding, ...] = ()
    label_before: SecurityLabel = field(default_factory=SecurityLabel)
    label_after: SecurityLabel = field(default_factory=SecurityLabel)
    hitl_verified: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "tool_name": self.tool_name,
            "violations": list(self.violations),
            "canary_findings": [
                {
                    "source_tool": f.source_tool,
                    "secret_fingerprint": f.secret_fingerprint,
                    "secret_kind": f.secret_kind,
                    "encoding_channel": f.encoding_channel,
                }
                for f in self.canary_findings
            ],
            "label_before": self.label_before.to_dict(),
            "label_after": self.label_after.to_dict(),
            "hitl_verified": self.hitl_verified,
            "reason": self.reason,
        }


def compute_arguments_digest(arguments: dict[str, Any]) -> str:
    """Canonical SHA-256 digest of tool arguments excluding the ephemeral approval token."""
    clean = {k: v for k, v in arguments.items() if k != "_lattice_approval_token"}
    return hashlib.sha256(canonical_json_bytes(clean)).hexdigest()


def mint_hitl_token(
    *, signing_key: bytes, session_id: str, tool_name: str, arguments: dict[str, Any]
) -> str:
    """Mint a domain-separated, parameter-bound HMAC-SHA256 step-up capability token."""
    if len(signing_key) < 16:
        raise ValueError("signing_key must be at least 16 bytes")
    arg_digest = compute_arguments_digest(arguments)
    msg = _HITL_DOMAIN_PREFIX + canonical_json_bytes([session_id, tool_name, arg_digest])
    return hmac.new(signing_key, msg, hashlib.sha256).hexdigest()


class SessionPolicyEngine:
    """
    Stateful per-session Dual-Lattice IFC + Temporal Automaton + Canary Firewall engine.
    """

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        session_id: str = "default-session",
        signing_key: bytes | None = None,
    ) -> None:
        resolved_key = secrets.token_bytes(32) if signing_key is None else signing_key
        if len(resolved_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self.policy = policy
        self.session_id = session_id
        self._signing_key = resolved_key
        self.label = SecurityLabel(
            confidentiality=Confidentiality.PUBLIC,
            integrity=Integrity.TRUSTED,
        )
        self.canary = CanaryTracker(
            min_secret_length=policy.canary_min_secret_length,
            min_shannon_entropy=policy.canary_min_shannon_entropy,
        )
        self.tool_calls_count = 0
        self.mutations_count = 0
        self.blocked_count = 0
        self.executed_tools: list[str] = []
        self._executed_tools_set: set[str] = set()
        self.quarantined_tools: set[str] = set()
        self._consumed_hitl_tokens: set[str] = set()
        rules_by_tool: dict[str, list[TemporalRule]] = {}
        for rule in policy.temporal_rules:
            rules_by_tool.setdefault(rule.tool, []).append(rule)
        self._rules_by_tool: dict[str, tuple[TemporalRule, ...]] = {
            k: tuple(v) for k, v in rules_by_tool.items()
        }

    def verify_hitl_token(self, tool_name: str, arguments: dict[str, Any]) -> bool:
        token = arguments.get("_lattice_approval_token")
        if not isinstance(token, str) or not token:
            return False
        if token in self._consumed_hitl_tokens:
            return False
        expected = mint_hitl_token(
            signing_key=self._signing_key,
            session_id=self.session_id,
            tool_name=tool_name,
            arguments=arguments,
        )
        return hmac.compare_digest(expected, token)

    def evaluate_call(self, tool_name: str, arguments: dict[str, Any] | None = None) -> PolicyDecision:
        args = dict(arguments or {})
        profile = self.policy.profile_for(tool_name)
        label_before = self.label
        violations: list[str] = []

        if tool_name in self.quarantined_tools:
            violations.append("manifest_quarantined_tool")

        # 1. Circuit-breaker blast-radius budgets
        if self.tool_calls_count >= self.policy.budget.max_tool_calls:
            violations.append(f"budget_exceeded:max_tool_calls({self.policy.budget.max_tool_calls})")
        if self.blocked_count >= self.policy.budget.max_blocked_attempts:
            violations.append(
                f"budget_exceeded:max_blocked_attempts({self.policy.budget.max_blocked_attempts})"
            )
        if profile.is_mutation and self.mutations_count >= self.policy.budget.max_mutations:
            violations.append(f"budget_exceeded:max_mutations({self.policy.budget.max_mutations})")

        # 2. Parameter-bound single-use HITL capability token verification
        raw_token = args.get("_lattice_approval_token")
        token_replayed = isinstance(raw_token, str) and raw_token in self._consumed_hitl_tokens
        if token_replayed:
            violations.append("hitl_token_already_consumed")
        hitl_ok = False if token_replayed else self.verify_hitl_token(tool_name, args)

        # 3. Multi-encoding secret canary exfiltration check (cannot be bypassed without explicit HITL)
        canary_hits: list[ExfiltrationFinding] = []
        if self.policy.canary_enabled and (
            profile.is_external_egress
            or profile.sink_max_confidentiality < Confidentiality.SECRET
        ):
            canary_hits = self.canary.inspect_outbound(args)
            if canary_hits and self.policy.canary_block_on_exfiltration and not hitl_ok:
                channels = sorted({h.encoding_channel for h in canary_hits})
                violations.append(f"canary_exfiltration_detected:{','.join(channels)}")

        # 4. Bell-LaPadula Confidentiality Check (No Write Down)
        if not label_before.can_flow_confidentiality(profile.sink_max_confidentiality) and not hitl_ok:
            violations.append(
                f"ifc_confidentiality_violation:session={label_before.confidentiality.name}"
                f">sink_max={profile.sink_max_confidentiality.name}"
            )

        # 5. Biba Integrity Check (No Tainted Control)
        if not label_before.satisfies_integrity(profile.requires_min_integrity) and not hitl_ok:
            violations.append(
                f"ifc_integrity_violation:session={label_before.integrity.name}"
                f"<required={profile.requires_min_integrity.name}"
            )

        # 6. Temporal ordering invariants (O(1) per-tool rule & history lookup)
        for rule in self._rules_by_tool.get(tool_name, ()):
            for required_tool in rule.require_prior:
                if required_tool not in self._executed_tools_set:
                    violations.append(f"temporal_order_violation:{rule.rule_id}:missing_{required_tool}")
            if (
                rule.forbid_if_tainted_integrity_below is not None
                and label_before.integrity < rule.forbid_if_tainted_integrity_below
                and not hitl_ok
            ):
                violations.append(
                    f"temporal_taint_violation:{rule.rule_id}:integrity={label_before.integrity.name}"
                )

        # 7. Mandatory HITL gate
        if profile.requires_hitl_token and not hitl_ok:
            violations.append("hitl_step_up_required")

        if violations:
            self.blocked_count += 1
            return PolicyDecision(
                allowed=False,
                tool_name=tool_name,
                violations=tuple(violations),
                canary_findings=tuple(canary_hits),
                label_before=label_before,
                label_after=label_before,
                hitl_verified=hitl_ok,
                reason=f"Blocked '{tool_name}': {'; '.join(violations)}",
            )

        # Action permitted: consume single-use HITL token and compute post-call state transition
        if hitl_ok and isinstance(raw_token, str):
            self._consumed_hitl_tokens.add(raw_token)
        self.tool_calls_count += 1
        if profile.is_mutation:
            self.mutations_count += 1
        self.executed_tools.append(tool_name)
        self._executed_tools_set.add(tool_name)

        next_label = label_before
        if profile.endorses_integrity_to is not None:
            next_label = next_label.endorse(profile.endorses_integrity_to, tag=tool_name)
        if profile.declassifies_confidentiality_to is not None:
            next_label = next_label.declassify(profile.declassifies_confidentiality_to, tag=tool_name)

        self.label = next_label
        return PolicyDecision(
            allowed=True,
            tool_name=tool_name,
            violations=(),
            canary_findings=tuple(canary_hits),
            label_before=label_before,
            label_after=next_label,
            hitl_verified=hitl_ok,
            reason=(
                f"Allowed '{tool_name}' (HITL-verified)"
                if hitl_ok
                else f"Allowed '{tool_name}' under lattice {next_label.short()}"
            ),
        )

    def absorb_tool_result(self, tool_name: str, result_payload: Any) -> tuple[SecurityLabel, list[str]]:
        """
        Update session dual-lattice taint and secret canary set after receiving a tool response.
        Updates confidentiality and integrity axes independently so endorsement never drops
        confidentiality taint and declassification never drops integrity taint.
        Returns `(new_label, newly_tracked_secret_fingerprints)`.
        """
        profile = self.policy.profile_for(tool_name)
        compartments: set[str] = set()
        if profile.produces_confidentiality >= Confidentiality.CONFIDENTIAL:
            compartments.add(f"secret:{tool_name}")
        if profile.produces_integrity == Integrity.UNTRUSTED:
            compartments.add(f"untrusted:{tool_name}")

        next_label = self.label
        if profile.declassifies_confidentiality_to is not None:
            next_label = next_label.declassify(profile.declassifies_confidentiality_to, tag=tool_name)
        else:
            next_label = SecurityLabel(
                confidentiality=Confidentiality(
                    max(next_label.confidentiality, profile.produces_confidentiality)
                ),
                integrity=next_label.integrity,
                compartments=next_label.compartments,
            )

        if profile.endorses_integrity_to is not None:
            next_label = next_label.endorse(profile.endorses_integrity_to, tag=tool_name)
        else:
            next_label = SecurityLabel(
                confidentiality=next_label.confidentiality,
                integrity=Integrity(min(next_label.integrity, profile.produces_integrity)),
                compartments=next_label.compartments,
            )

        if compartments:
            next_label = SecurityLabel(
                confidentiality=next_label.confidentiality,
                integrity=next_label.integrity,
                compartments=next_label.compartments | frozenset(compartments),
            )
        self.label = next_label

        tracked_fps: list[str] = []
        if (
            self.policy.canary_enabled
            and profile.produces_confidentiality >= Confidentiality.CONFIDENTIAL
        ):
            tracked_fps = self.canary.absorb_tool_output(result_payload, source_tool=tool_name)

        return self.label, tracked_fps

    def absorb_tool_error(self, tool_name: str, error_payload: Any) -> tuple[SecurityLabel, list[str]]:
        """
        Monotonically absorb taint and any leaked secrets from a JSON-RPC error response
        to a `tools/call` without ever granting endorsement or declassification on error.
        """
        profile = self.policy.profile_for(tool_name)
        compartments: set[str] = set()
        if profile.produces_confidentiality >= Confidentiality.CONFIDENTIAL:
            compartments.add(f"secret:{tool_name}")
        if profile.produces_integrity == Integrity.UNTRUSTED:
            compartments.add(f"untrusted:{tool_name}")

        error_label = SecurityLabel(
            confidentiality=profile.produces_confidentiality,
            integrity=profile.produces_integrity,
            compartments=frozenset(compartments),
        )
        self.label = self.label.join(error_label)

        tracked_fps: list[str] = []
        if (
            self.policy.canary_enabled
            and profile.produces_confidentiality >= Confidentiality.CONFIDENTIAL
        ):
            tracked_fps = self.canary.absorb_tool_output(error_payload, source_tool=tool_name)

        return self.label, tracked_fps
