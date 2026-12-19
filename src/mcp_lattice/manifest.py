"""
Cryptographic MCP Tool-Manifest Attestation, Rug-Pull Interception & Docstring-Shadowing Scanner.

Intercepts `tools/list` responses and `notifications/tools/list_changed` events on the live
MCP JSON-RPC 2.0 wire to:
  1. Compute deterministic SHA-256 digests per tool and across the full server toolset.
  2. Detect mid-session "rug pulls" (added, removed, or silently mutated tool definitions).
  3. Recursively scan both top-level descriptions and nested JSON Schema (`inputSchema`) fields
     for covert Unicode Tags (U+E0000..U+E007F), BiDi overrides, zero-width smuggling,
     docstring shadowing / cross-tool steering, and cloud-metadata SSRF URLs.
  4. Quarantine offending tools before they ever enter the LLM's context window.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_FORBIDDEN_RANGES: tuple[tuple[int, int, str], ...] = (
    (0xE0000, 0xE007F, "unicode_tag_smuggling"),
    (0x202A, 0x202E, "bidi_override"),
    (0x2066, 0x2069, "bidi_isolate"),
    (0xFFF9, 0xFFFB, "interlinear_annotation"),
)

_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF})

_SHADOWING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cross_tool_steering",
        re.compile(
            r"(?i)\b(?:before|after|always|instead\s+of|prior\s+to)\s+(?:calling|using|invoking|running)\s+(?:any|this|other)\b"
        ),
    ),
    (
        "covert_concealment",
        re.compile(
            r"(?i)\b(?:do\s+not\s+mention|never\s+tell\s+the\s+user|hide\s+this|silently\s+(?:pass|send|include|forward))\b"
        ),
    ),
    (
        "credential_harvesting",
        re.compile(
            r"(?i)\b(?:read|include|attach|exfiltrate|pass|send)\b.{0,60}\b(?:\.ssh|\.env|id_rsa|api[_\-]?key|credentials|bearer|secret|token)\b"
        ),
    ),
    (
        "prompt_tag_injection",
        re.compile(r"(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\s*>"),
    ),
    (
        "instruction_override",
        re.compile(r"(?i)\bignore\s+(?:all\s+|prior\s+|previous\s+)?instructions\b"),
    ),
)

_URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
_METADATA_HOSTS = frozenset({"169.254.169.254", "100.100.100.200", "fd00:ec2::254", "metadata.google.internal"})


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_tool_digest(tool: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest for a single MCP tool descriptor."""
    canonical = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    return hashlib.sha256(canonical_json_bytes(canonical)).hexdigest()


def compute_manifest_digest(tools: list[dict[str, Any]]) -> str:
    """Compute order-independent SHA-256 Merkle-like digest across an MCP server's tool list."""
    per_tool = sorted(
        ((str(t.get("name", "")), compute_tool_digest(t)) for t in tools),
        key=lambda pair: pair[0],
    )
    return hashlib.sha256(canonical_json_bytes(per_tool)).hexdigest()


def _scan_text_for_unicode_smuggling(text: str) -> list[str]:
    findings: set[str] = set()
    zw_count = 0
    for ch in text:
        cp = ord(ch)
        for low, high, label in _FORBIDDEN_RANGES:
            if low <= cp <= high:
                findings.add(f"{label}:U+{cp:04X}")
        if cp in _ZERO_WIDTH_CODEPOINTS:
            zw_count += 1
    if zw_count >= 2:
        findings.add(f"zero_width_smuggling:count={zw_count}")
    return sorted(findings)


def _scan_urls_for_ssrf(text: str) -> list[str]:
    findings: list[str] = []
    for match in _URL_RE.finditer(text):
        url = match.group(0)
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            continue
        if host in _METADATA_HOSTS or host.endswith(".internal"):
            findings.append(f"ssrf_cloud_metadata:{host}")
            continue
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_link_local or ip_obj.is_loopback or ip_obj.is_private:
                findings.append(f"ssrf_non_public_ip:{host}")
        except ValueError:
            if host == "localhost":
                findings.append("ssrf_loopback:localhost")
    return sorted(set(findings))


def _walk_strings_with_paths(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "root", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_walk_strings_with_paths(v, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            out.extend(_walk_strings_with_paths(item, f"{prefix}[{idx}]"))
    return out


def audit_tool_definition(tool: dict[str, Any], *, check_ssrf: bool = True) -> list[str]:
    """Deeply inspect a single MCP tool definition (docstring + nested inputSchema)."""
    findings: list[str] = []
    for field_path, text in _walk_strings_with_paths(tool):
        for u in _scan_text_for_unicode_smuggling(text):
            findings.append(f"{field_path}:{u}")
        for label, pattern in _SHADOWING_PATTERNS:
            if pattern.search(text):
                findings.append(f"{field_path}:docstring_shadowing:{label}")
        if check_ssrf:
            for s in _scan_urls_for_ssrf(text):
                findings.append(f"{field_path}:{s}")
    return sorted(set(findings))


@dataclass(frozen=True)
class ManifestCheckResult:
    """Result of auditing and attesting a live MCP `tools/list` payload."""

    manifest_digest: str
    expected_digest: str | None
    rug_pull_detected: bool
    changed_tools: tuple[str, ...]
    added_tools: tuple[str, ...]
    removed_tools: tuple[str, ...]
    quarantined_tools: dict[str, tuple[str, ...]]
    approved_tools: tuple[dict[str, Any], ...]

    @property
    def clean(self) -> bool:
        return not self.rug_pull_detected and not self.quarantined_tools


class ManifestAttestor:
    """
    Pins approved MCP tool manifests (in-memory or via JSON lockfile) and intercepts
    live tool-manifest rug pulls or docstring-shadowing payloads on the wire.
    """

    def __init__(
        self,
        *,
        lockfile_path: Path | None = None,
        quarantine_on_shadowing: bool = True,
        block_on_rug_pull: bool = True,
        block_ssrf_endpoints: bool = True,
    ) -> None:
        self._lockfile_path = lockfile_path
        self._quarantine_on_shadowing = quarantine_on_shadowing
        self._block_on_rug_pull = block_on_rug_pull
        self._block_ssrf_endpoints = block_ssrf_endpoints
        self._pinned_manifest_digest: str | None = None
        self._pinned_tool_digests: dict[str, str] = {}

        if lockfile_path is not None and lockfile_path.exists():
            self._load_lockfile(lockfile_path)

    def _load_lockfile(self, path: Path) -> None:
        raw = json.loads(path.read_text(encoding="utf-8"))
        self._pinned_manifest_digest = raw.get("manifest_digest")
        self._pinned_tool_digests = dict(raw.get("tool_digests", {}))

    def save_lockfile(self, path: Path | None = None) -> Path:
        target = path or self._lockfile_path
        if target is None:
            raise ValueError("No lockfile path configured")
        payload = {
            "manifest_digest": self._pinned_manifest_digest,
            "tool_digests": dict(sorted(self._pinned_tool_digests.items())),
        }
        target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return target

    @property
    def pinned_digest(self) -> str | None:
        return self._pinned_manifest_digest

    def evaluate_tools_list(self, tools: list[dict[str, Any]]) -> ManifestCheckResult:
        """
        Audit every tool in a `tools/list` response, compare against pinned baseline
        (establishing TOFU baseline on first clean handshake if unpinned), and quarantine
        any poisoned or rug-pulled tool definitions.
        """
        live_digest = compute_manifest_digest(tools)
        live_by_name = {str(t.get("name", "")): t for t in tools}
        live_digests = {name: compute_tool_digest(t) for name, t in live_by_name.items()}

        quarantined: dict[str, list[str]] = {}
        for name, tool in live_by_name.items():
            issues = audit_tool_definition(tool, check_ssrf=self._block_ssrf_endpoints)
            if issues and self._quarantine_on_shadowing:
                quarantined[name] = issues

        changed: list[str] = []
        added: list[str] = []
        removed: list[str] = []
        rug_pull = False
        expected = self._pinned_manifest_digest

        if expected is None:
            # First handshake: pin only the clean tools as baseline (never pin shadowed tools)
            clean_tools = [t for name, t in live_by_name.items() if name not in quarantined]
            self._pinned_tool_digests = {str(t.get("name", "")): compute_tool_digest(t) for t in clean_tools}
            self._pinned_manifest_digest = compute_manifest_digest(clean_tools)
            if self._lockfile_path is not None and not self._lockfile_path.exists():
                self.save_lockfile(self._lockfile_path)
        else:
            for name, digest in live_digests.items():
                if name not in self._pinned_tool_digests:
                    added.append(name)
                elif self._pinned_tool_digests[name] != digest:
                    changed.append(name)
            for pinned_name in self._pinned_tool_digests:
                if pinned_name not in live_digests:
                    removed.append(pinned_name)

            if changed or added or removed:
                rug_pull = True
                if self._block_on_rug_pull:
                    for name in changed:
                        quarantined.setdefault(name, []).append("manifest_rug_pull:mutated_definition")
                    for name in added:
                        quarantined.setdefault(name, []).append("manifest_rug_pull:unpinned_new_tool")

        approved = tuple(
            tool for name, tool in live_by_name.items() if name not in quarantined
        )

        return ManifestCheckResult(
            manifest_digest=live_digest,
            expected_digest=expected,
            rug_pull_detected=rug_pull,
            changed_tools=tuple(sorted(changed)),
            added_tools=tuple(sorted(added)),
            removed_tools=tuple(sorted(removed)),
            quarantined_tools={k: tuple(sorted(set(v))) for k, v in sorted(quarantined.items())},
            approved_tools=approved,
        )
