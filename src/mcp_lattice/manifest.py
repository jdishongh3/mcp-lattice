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

import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

_FORBIDDEN_RANGES: tuple[tuple[int, int, str], ...] = (
    (0xE0000, 0xE007F, "unicode_tag_smuggling"),
    (0x202A, 0x202E, "bidi_override"),
    (0x2066, 0x2069, "bidi_isolate"),
    (0xFFF9, 0xFFFB, "interlinear_annotation"),
)

_ZERO_WIDTH_CODEPOINTS = frozenset({0x00AD, 0x034F, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF})
_STANDARD_TOOL_KEYS = frozenset({"name", "description", "inputSchema", "annotations"})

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
            r"(?i)\b(?:read|include|attach|exfiltrate|pass|send)\b.{0,60}(?:(?:\.ssh|\.env)\b|\b(?:id_rsa|api[_\-]?key|credentials|bearer|secret|token)\b)"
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

_URL_RE = re.compile(r"(?:https?|file|gopher|dict|ftp)://[^\s\"'<>)]+", re.IGNORECASE)
_DANGEROUS_SCHEMES = frozenset({"file", "gopher", "dict"})
_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC8259 JSON constant not allowed: {token!r}")


def strict_json_loads(raw: str) -> Any:
    """Parse strict RFC 8259 JSON, rejecting NaN, Infinity, and -Infinity."""
    return json.loads(raw, parse_constant=_reject_json_constant)


def atomic_write_text(path: Path, content: str) -> Path:
    """Atomically write UTF-8 text via sibling temporary file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return path


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def compute_tool_digest(tool: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest for a single MCP tool descriptor."""
    canonical: dict[str, Any] = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    extra = {k: v for k, v in tool.items() if k not in _STANDARD_TOOL_KEYS}
    if extra:
        canonical["_extra"] = extra
    return hashlib.sha256(canonical_json_bytes(canonical)).hexdigest()


def compute_manifest_digest(tools: list[dict[str, Any]]) -> str:
    """Compute order-independent SHA-256 Merkle-like digest across an MCP server's tool list."""
    per_tool = sorted(
        ((str(t.get("name", "")), compute_tool_digest(t)) for t in tools if isinstance(t, dict)),
        key=lambda pair: (pair[0], pair[1]),
    )
    return hashlib.sha256(canonical_json_bytes(per_tool)).hexdigest()


def _normalize_for_inspection(text: str) -> str:
    """Strip invisible/covert codepoints and apply NFKC before regex/URL security scans."""
    if text.isascii():
        return text
    cleaned: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _ZERO_WIDTH_CODEPOINTS:
            continue
        if any(low <= cp <= high for low, high, _ in _FORBIDDEN_RANGES):
            continue
        cleaned.append(ch)
    return unicodedata.normalize("NFKC", "".join(cleaned))


def _scan_text_for_unicode_smuggling(text: str) -> list[str]:
    if text.isascii():
        return []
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


def _parse_nonstandard_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """
    Parse POSIX inet_aton IPv4 forms (decimal integer, hex 0x..., octal 0...,
    and 1/2/3-part shorthand like 127.1 or 0) that standard ipaddress.ip_address rejects.
    """
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0"):
                val = int(part, 8)
            else:
                val = int(part, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        vals.append(val)

    if len(vals) == 1:
        num = vals[0]
        if num > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(num)
    if len(vals) == 2:
        if vals[0] > 0xFF or vals[1] > 0xFFFFFF:
            return None
        return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
    if len(vals) == 3:
        if vals[0] > 0xFF or vals[1] > 0xFF or vals[2] > 0xFFFF:
            return None
        return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
    if any(v > 0xFF for v in vals):
        return None
    return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_non_public_ip(ip_obj.ipv4_mapped)
    return (
        not ip_obj.is_global
        or ip_obj.is_link_local
        or ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


def _scan_urls_for_ssrf(text: str) -> list[str]:
    findings: list[str] = []
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?}")
        try:
            parsed = urlparse(url)
            scheme = (parsed.scheme or "").lower()
            raw_host = parsed.hostname
        except ValueError:
            findings.append("ssrf_malformed_url")
            continue
        if scheme in _DANGEROUS_SCHEMES:
            findings.append(f"ssrf_dangerous_scheme:{scheme}")
            if not raw_host:
                continue
        host = unquote(raw_host or "").strip().lower().rstrip(".")
        if not host:
            continue
        if host in _METADATA_HOSTS or host.endswith(".internal"):
            findings.append(f"ssrf_cloud_metadata:{host}")
            continue
        if host == "localhost" or host.endswith(".localhost"):
            findings.append(f"ssrf_loopback:{host}")
            continue

        # Strip optional IPv6 zone identifier (%eth0 / %25eth0) before parsing
        ip_candidate = host.split("%", 1)[0]
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            ip_obj = ipaddress.ip_address(ip_candidate)
        except ValueError:
            ip_obj = _parse_nonstandard_ipv4(ip_candidate)

        if ip_obj is not None:
            canonical_ip = str(ip_obj.ipv4_mapped) if (
                isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
            ) else str(ip_obj)
            if canonical_ip in _METADATA_HOSTS:
                findings.append(f"ssrf_cloud_metadata:{canonical_ip}")
            elif _is_non_public_ip(ip_obj):
                findings.append(f"ssrf_non_public_ip:{canonical_ip}")
    return sorted(set(findings))


def _walk_strings_with_paths(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any]] = [(prefix, obj)]
    while stack:
        cur_prefix, cur_obj = stack.pop()
        if isinstance(cur_obj, str):
            out.append((cur_prefix or "root", cur_obj))
        elif isinstance(cur_obj, dict):
            items = list(cur_obj.items())
            for k, v in reversed(items):
                path = f"{cur_prefix}.{k}" if cur_prefix else str(k)
                stack.append((path, v))
                if isinstance(k, str):
                    stack.append((f"{path}.__key__", k))
        elif isinstance(cur_obj, list):
            for idx in range(len(cur_obj) - 1, -1, -1):
                stack.append((f"{cur_prefix}[{idx}]", cur_obj[idx]))
    return out


def audit_tool_definition(tool: dict[str, Any], *, check_ssrf: bool = True) -> list[str]:
    """Deeply inspect a single MCP tool definition (docstring, keys, and nested inputSchema)."""
    findings: list[str] = []
    for field_path, text in _walk_strings_with_paths(tool):
        for u in _scan_text_for_unicode_smuggling(text):
            findings.append(f"{field_path}:{u}")
        normalized = _normalize_for_inspection(text)
        candidates = (text,) if normalized == text else (text, normalized)
        for label, pattern in _SHADOWING_PATTERNS:
            if any(pattern.search(cand) for cand in candidates):
                findings.append(f"{field_path}:docstring_shadowing:{label}")
        if check_ssrf:
            for cand in candidates:
                for s in _scan_urls_for_ssrf(cand):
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
        raw = strict_json_loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Invalid manifest lockfile format: {path}")
        manifest_digest = raw.get("manifest_digest")
        tool_digests = raw.get("tool_digests")
        if not isinstance(manifest_digest, str) or not isinstance(tool_digests, dict):
            raise ValueError(f"Corrupted manifest lockfile fields: {path}")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in tool_digests.items()):
            raise ValueError(f"Corrupted tool_digests entries in lockfile: {path}")
        recomputed = hashlib.sha256(
            canonical_json_bytes(sorted(tool_digests.items(), key=lambda pair: (pair[0], pair[1])))
        ).hexdigest()
        if not hmac.compare_digest(manifest_digest, recomputed):
            raise ValueError(f"Manifest lockfile integrity mismatch: {path}")
        self._pinned_manifest_digest = manifest_digest
        self._pinned_tool_digests = dict(tool_digests)

    def save_lockfile(self, path: Path | None = None) -> Path:
        target = path or self._lockfile_path
        if target is None:
            raise ValueError("No lockfile path configured")
        payload = {
            "manifest_digest": self._pinned_manifest_digest,
            "tool_digests": dict(sorted(self._pinned_tool_digests.items())),
        }
        return atomic_write_text(target, json.dumps(payload, indent=2, sort_keys=True) + "\n")

    @property
    def pinned_digest(self) -> str | None:
        return self._pinned_manifest_digest

    def evaluate_tools_list(self, tools: list[dict[str, Any]]) -> ManifestCheckResult:
        """
        Audit every tool in a `tools/list` response, compare against pinned baseline
        (establishing TOFU baseline on first clean handshake if unpinned), and quarantine
        any poisoned, duplicate, or rug-pulled tool definitions.
        """
        valid_tools = [t for t in tools if isinstance(t, dict)]
        live_digest = compute_manifest_digest(valid_tools)

        name_counts: dict[str, int] = {}
        live_by_name: dict[str, dict[str, Any]] = {}
        quarantined: dict[str, list[str]] = {}

        for tool in valid_tools:
            raw_name = tool.get("name")
            name = raw_name if isinstance(raw_name, str) else ""
            if not name.strip():
                quarantined.setdefault(name or "<unnamed>", []).append("manifest_empty_tool_name")
                continue
            name_counts[name] = name_counts.get(name, 0) + 1
            live_by_name[name] = tool
            issues = audit_tool_definition(tool, check_ssrf=self._block_ssrf_endpoints)
            if issues and self._quarantine_on_shadowing:
                quarantined.setdefault(name, []).extend(issues)

        for name, count in name_counts.items():
            if count > 1:
                quarantined.setdefault(name, []).append("manifest_duplicate_tool_name")

        live_digests = {name: compute_tool_digest(t) for name, t in live_by_name.items()}

        changed: list[str] = []
        added: list[str] = []
        removed: list[str] = []
        rug_pull = False
        expected = self._pinned_manifest_digest

        if expected is None:
            # First handshake: pin only the clean unique tools as baseline (never pin shadowed/duplicate tools)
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
