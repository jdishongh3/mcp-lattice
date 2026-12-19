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
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp_lattice.canary import CanaryTracker, ExfiltrationFinding
from mcp_lattice.lattice import Confidentiality, Integrity, SecurityLabel
from mcp_lattice.manifest import canonical_json_bytes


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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ToolProfile:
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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TemporalRule:
        min_i = raw.get("forbid_if_tainted_integrity_below")
        return cls(
            rule_id=str(raw["rule_id"]),
            tool=str(raw["tool"]),
            require_prior=tuple(raw.get("require_prior", ())),
            forbid_if_tainted_integrity_below=Integrity.parse(min_i) if min_i is not None else None,
            description=str(raw.get("description", "")),
        )


@dataclass(frozen=True)
class BudgetPolicy:
    max_tool_calls: int = 40
    max_mutations: int = 5
    max_blocked_attempts: int = 10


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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyConfig:
        budget_raw = raw.get("budget", {})
        manifest_raw = raw.get("manifest_policy", {})
        canary_raw = raw.get("canary_policy", {})
        return cls(
            policy_id=str(raw.get("policy_id", "default-ifc-policy")),
            description=str(raw.get("description", "")),
            default_tool_profile=ToolProfile.from_dict(raw.get("default_tool_profile", {})),
            budget=BudgetPolicy(
                max_tool_calls=int(budget_raw.get("max_tool_calls", 40)),
                max_mutations=int(budget_raw.get("max_mutations", 5)),
                max_blocked_attempts=int(budget_raw.get("max_blocked_attempts", 10)),
            ),
            tools={name: ToolProfile.from_dict(cfg) for name, cfg in raw.get("tools", {}).items()},
            temporal_rules=tuple(TemporalRule.from_dict(r) for r in raw.get("temporal_rules", ())),
            quarantine_on_shadowing=bool(manifest_raw.get("quarantine_on_shadowing", True)),
            block_on_rug_pull=bool(manifest_raw.get("block_on_rug_pull", True)),
            block_ssrf_endpoints=bool(manifest_raw.get("block_ssrf_endpoints", True)),
            canary_enabled=bool(canary_raw.get("enabled", True)),
            canary_min_secret_length=int(canary_raw.get("min_secret_length", 10)),
            canary_min_shannon_entropy=float(canary_raw.get("min_shannon_entropy", 3.2)),
            canary_block_on_exfiltration=bool(canary_raw.get("block_on_exfiltration", True)),
        )

    @classmethod
    def from_file(cls, path: Path) -> PolicyConfig:
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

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
    """Mint a parameter-bound HMAC-SHA256 step-up capability token."""
    if len(signing_key) < 16:
        raise ValueError("signing_key must be at least 16 bytes")
    arg_digest = compute_arguments_digest(arguments)
    msg = f"{session_id}:{tool_name}:{arg_digest}".encode("utf-8")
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
        signing_key: bytes = b"mcp-lattice-ephemeral-signing-key-32b!",
    ) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self.policy = policy
        self.session_id = session_id
        self._signing_key = signing_key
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
        self.quarantined_tools: set[str] = set()

    def verify_hitl_token(self, tool_name: str, arguments: dict[str, Any]) -> bool:
        token = arguments.get("_lattice_approval_token")
        if not isinstance(token, str) or not token:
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

        # 2. Parameter-bound HITL capability token verification
        hitl_ok = self.verify_hitl_token(tool_name, args)

        # 3. Multi-encoding secret canary exfiltration check (cannot be bypassed without explicit HITL)
        canary_hits: list[ExfiltrationFinding] = []
        if self.policy.canary_enabled and (
            profile.is_external_egress
            or profile.sink_max_confidentiality < Confidentiality.CONFIDENTIAL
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

        # 6. Temporal ordering invariants
        for rule in self.policy.temporal_rules:
            if rule.tool != tool_name:
                continue
            for required_tool in rule.require_prior:
                if required_tool not in self.executed_tools:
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

        # Action permitted: compute post-call state transition
        self.tool_calls_count += 1
        if profile.is_mutation:
            self.mutations_count += 1
        self.executed_tools.append(tool_name)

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
        Returns `(new_label, newly_tracked_secret_fingerprints)`.
        """
        profile = self.policy.profile_for(tool_name)
        compartments: set[str] = set()
        if profile.produces_confidentiality >= Confidentiality.CONFIDENTIAL:
            compartments.add(f"secret:{tool_name}")
        if profile.produces_integrity == Integrity.UNTRUSTED:
            compartments.add(f"untrusted:{tool_name}")

        response_label = SecurityLabel(
            confidentiality=profile.produces_confidentiality,
            integrity=profile.produces_integrity,
            compartments=frozenset(compartments),
        )
        if profile.endorses_integrity_to is not None:
            self.label = self.label.endorse(profile.endorses_integrity_to, tag=tool_name)
        else:
            self.label = self.label.join(response_label)

        tracked_fps: list[str] = []
        if (
            self.policy.canary_enabled
            and profile.produces_confidentiality >= Confidentiality.CONFIDENTIAL
        ):
            tracked_fps = self.canary.absorb_tool_output(result_payload, source_tool=tool_name)

        return self.label, tracked_fps
