"""
Formal Dual-Lattice Information-Flow Control (IFC) for Agentic MCP Sessions.

Implements the product lattice L = (C x I) inspired by Denning (1976), Bell-LaPadula
confidentiality ("no write down"), and Biba integrity ("no tainted privileged execution"):

  Confidentiality semilattice (join = max):
      PUBLIC (0) ⊑ INTERNAL (1) ⊑ CONFIDENTIAL (2) ⊑ SECRET (3)

  Integrity semilattice (taint propagation = min):
      UNTRUSTED (0) ⊑ AIRLOCKED (1) ⊑ VERIFIED (2) ⊑ TRUSTED (3)

When an agent invokes a tool that reads data of label (c_in, i_in), the session context
label transitions monotonically:
      (C', I') = (max(C, c_in), min(I, i_in))

Before invoking a downstream tool requiring sink_max_confidentiality c_max and
requires_min_integrity i_min, the runtime verifies:
      C <= c_max   (Confidentiality / Non-Interference: prevents Lethal Trifecta exfiltration)
      I >= i_min   (Integrity / Confused Deputy barrier: prevents untrusted control hijack)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Confidentiality(IntEnum):
    """Bell-LaPadula confidentiality hierarchy (higher = more sensitive)."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def parse(cls, value: str | int | Confidentiality) -> Confidentiality:
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise ValueError(f"Boolean value {value!r} is not a valid Confidentiality")
        if isinstance(value, int):
            return cls(value)
        if isinstance(value, str):
            return cls[value.strip().upper()]
        raise ValueError(f"Unsupported Confidentiality value: {value!r}")


class Integrity(IntEnum):
    """Biba integrity hierarchy (higher = more trustworthy)."""

    UNTRUSTED = 0
    AIRLOCKED = 1
    VERIFIED = 2
    TRUSTED = 3

    @classmethod
    def parse(cls, value: str | int | Integrity) -> Integrity:
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise ValueError(f"Boolean value {value!r} is not a valid Integrity")
        if isinstance(value, int):
            return cls(value)
        if isinstance(value, str):
            return cls[value.strip().upper()]
        raise ValueError(f"Unsupported Integrity value: {value!r}")


@dataclass(frozen=True)
class SecurityLabel:
    """
    Immutable element of the Dual Information-Flow Lattice (C x I) with causal provenance tags.
    """

    confidentiality: Confidentiality = Confidentiality.PUBLIC
    integrity: Integrity = Integrity.TRUSTED
    compartments: frozenset[str] = field(default_factory=frozenset)

    def join(self, other: SecurityLabel) -> SecurityLabel:
        """
        Least upper bound in taint space:
        - Confidentiality rises to the maximum sensitivity absorbed into context.
        - Integrity drops to the minimum trustworthiness absorbed into context.
        - Provenance compartments accumulate monotonically.
        """
        return SecurityLabel(
            confidentiality=Confidentiality(max(self.confidentiality, other.confidentiality)),
            integrity=Integrity(min(self.integrity, other.integrity)),
            compartments=self.compartments | other.compartments,
        )

    def can_flow_confidentiality(self, sink_max: Confidentiality) -> bool:
        """Bell-LaPadula *-property (no write down): C_session <= C_sink_max."""
        return self.confidentiality <= sink_max

    def satisfies_integrity(self, min_required: Integrity) -> bool:
        """Biba integrity check (no tainted control): I_session >= I_min_required."""
        return self.integrity >= min_required

    def endorse(self, target_integrity: Integrity, *, tag: str | None = None) -> SecurityLabel:
        """Explicitly raise integrity (e.g., after Two-Room Airlock or signed HITL approval)."""
        new_i = Integrity(max(self.integrity, target_integrity))
        tags = self.compartments | ({f"endorsed:{tag}"} if tag else set())
        return SecurityLabel(
            confidentiality=self.confidentiality,
            integrity=new_i,
            compartments=frozenset(tags),
        )

    def declassify(
        self, target_confidentiality: Confidentiality, *, tag: str | None = None
    ) -> SecurityLabel:
        """Explicitly lower confidentiality (only via authorized declassification gate)."""
        new_c = Confidentiality(min(self.confidentiality, target_confidentiality))
        tags = self.compartments | ({f"declassified:{tag}"} if tag else set())
        return SecurityLabel(
            confidentiality=new_c,
            integrity=self.integrity,
            compartments=frozenset(tags),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidentiality": self.confidentiality.name,
            "integrity": self.integrity.name,
            "compartments": sorted(self.compartments),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SecurityLabel:
        return cls(
            confidentiality=Confidentiality.parse(raw.get("confidentiality", "PUBLIC")),
            integrity=Integrity.parse(raw.get("integrity", "TRUSTED")),
            compartments=frozenset(raw.get("compartments", ())),
        )

    def short(self) -> str:
        return f"({self.confidentiality.name}, {self.integrity.name})"
