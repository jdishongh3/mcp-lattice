"""
mcp-lattice: Runtime Dual-Lattice Information-Flow Control (IFC), Cryptographic MCP
Manifest Attestation, Multi-Encoding Exfiltration Firewall & Forensic Flight Recorder.

Author: Jacob William Dishongh (@jdishongh3)
Repository: https://github.com/jdishongh3/mcp-lattice
"""

from mcp_lattice.canary import CanaryTracker, ExfiltrationFinding, shannon_entropy
from mcp_lattice.lattice import Confidentiality, Integrity, SecurityLabel
from mcp_lattice.ledger import (
    HashChainedLedger,
    LedgerVerificationResult,
    ReplayReport,
    replay_ledger,
    verify_ledger_entries,
    verify_ledger_file,
)
from mcp_lattice.manifest import (
    ManifestAttestor,
    ManifestCheckResult,
    audit_tool_definition,
    compute_manifest_digest,
    compute_tool_digest,
)
from mcp_lattice.policy import (
    BudgetPolicy,
    PolicyConfig,
    PolicyDecision,
    SessionPolicyEngine,
    TemporalRule,
    ToolProfile,
    compute_arguments_digest,
    mint_hitl_token,
)
from mcp_lattice.proxy import MCPProxySession, run_stdio_proxy
from mcp_lattice.report import render_html_report, write_html_report

__all__ = [
    "BudgetPolicy",
    "CanaryTracker",
    "Confidentiality",
    "ExfiltrationFinding",
    "HashChainedLedger",
    "Integrity",
    "LedgerVerificationResult",
    "MCPProxySession",
    "ManifestAttestor",
    "ManifestCheckResult",
    "PolicyConfig",
    "PolicyDecision",
    "ReplayReport",
    "SecurityLabel",
    "SessionPolicyEngine",
    "TemporalRule",
    "ToolProfile",
    "audit_tool_definition",
    "compute_arguments_digest",
    "compute_manifest_digest",
    "compute_tool_digest",
    "mint_hitl_token",
    "render_html_report",
    "replay_ledger",
    "run_stdio_proxy",
    "shannon_entropy",
    "verify_ledger_entries",
    "verify_ledger_file",
    "write_html_report",
]

__version__ = "0.1.0"
