"""
Multi-Encoding Secret Canary & Covert Exfiltration Detector.

Tracks sensitive tokens absorbed from CONFIDENTIAL/SECRET MCP tool outputs (via structured
credential patterns + Shannon entropy extraction) and detects covert exfiltration attempts
inside outbound MCP tool arguments—even when obfuscated via:
  - Raw / case-folded substrings
  - Base64 & URL-safe Base64 (including inner offset slices)
  - Hex encoding
  - Single & double URL percent-encoding
  - String reversal
  - Whitespace / punctuation / separator chunking
  - Covert Unicode Tags (U+E0000..U+E007F) or NFKC homoglyphs
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote_plus

_STRUCTURED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_or_stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test|proj)_[A-Za-z0-9_\-]{12,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{12,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("explicit_canary", re.compile(r"\b(?:CANARY|SECRET|TOKEN|APIKEY)[_\-:=][A-Za-z0-9_\-]{8,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)

_HIGH_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-/+=!@#$%^&*~]{10,128}")
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b[0-9a-fA-F]{20,}\b")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _has_mixed_char_classes(token: str) -> bool:
    classes = sum(
        [
            any(c.islower() for c in token),
            any(c.isupper() for c in token),
            any(c.isdigit() for c in token),
            any(not c.isalnum() for c in token),
        ]
    )
    return classes >= 3


def _strip_covert_unicode(text: str) -> str:
    cleaned: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            continue
        if cp in (0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF):
            continue
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            continue
        cleaned.append(ch)
    return unicodedata.normalize("NFKC", "".join(cleaned))


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_flatten_strings(k))
            out.extend(_flatten_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            out.extend(_flatten_strings(item))
    elif obj is not None:
        out.append(str(obj))
    return out


@dataclass(frozen=True)
class TrackedSecret:
    """Fingerprint of a sensitive value learned from a privileged tool response."""

    fingerprint: str
    source_tool: str
    kind: str
    value: str
    compact: str
    reversed_value: str
    hex_lower: str
    b64_standard: str
    b64_urlsafe: str


@dataclass(frozen=True)
class ExfiltrationFinding:
    """Detected exfiltration attempt of a tracked secret inside outbound tool arguments."""

    source_tool: str
    secret_fingerprint: str
    secret_kind: str
    encoding_channel: str


class CanaryTracker:
    """
    Stateful per-session secret tracker & multi-encoding exfiltration detector.
    Never logs raw secret values in findings—only truncated SHA-256 fingerprints.
    """

    def __init__(
        self,
        *,
        min_secret_length: int = 10,
        min_shannon_entropy: float = 3.2,
    ) -> None:
        self._min_secret_length = min_secret_length
        self._min_shannon_entropy = min_shannon_entropy
        self._secrets: dict[str, TrackedSecret] = {}

    @property
    def tracked_count(self) -> int:
        return len(self._secrets)

    def _register_secret(self, raw_value: str, *, source_tool: str, kind: str) -> TrackedSecret | None:
        val = raw_value.strip()
        if len(val) < self._min_secret_length:
            return None
        fp = hashlib.sha256(val.encode("utf-8")).hexdigest()[:12]
        if fp in self._secrets:
            return self._secrets[fp]

        raw_bytes = val.encode("utf-8")
        compact = re.sub(r"[\s._:/\-]+", "", val).lower()
        entry = TrackedSecret(
            fingerprint=fp,
            source_tool=source_tool,
            kind=kind,
            value=val,
            compact=compact,
            reversed_value=val[::-1],
            hex_lower=raw_bytes.hex(),
            b64_standard=base64.b64encode(raw_bytes).decode("ascii").rstrip("="),
            b64_urlsafe=base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("="),
        )
        self._secrets[fp] = entry
        return entry

    def absorb_tool_output(self, payload: Any, *, source_tool: str) -> list[str]:
        """Extract structured credentials and high-entropy secrets from a sensitive tool response."""
        discovered_fps: list[str] = []
        blobs = _flatten_strings(payload)

        for blob in blobs:
            for kind, pattern in _STRUCTURED_SECRET_PATTERNS:
                for match in pattern.finditer(blob):
                    reg = self._register_secret(match.group(0), source_tool=source_tool, kind=kind)
                    if reg is not None:
                        discovered_fps.append(reg.fingerprint)

            for match in _HIGH_ENTROPY_TOKEN_RE.finditer(blob):
                token = match.group(0)
                if len(token) < self._min_secret_length:
                    continue
                if token.startswith("http") or "/" in token and token.count("/") >= 3:
                    continue
                if _has_mixed_char_classes(token) and shannon_entropy(token) >= self._min_shannon_entropy:
                    reg = self._register_secret(
                        token, source_tool=source_tool, kind="high_entropy_secret"
                    )
                    if reg is not None:
                        discovered_fps.append(reg.fingerprint)

        return sorted(set(discovered_fps))

    def _expand_outbound_candidates(self, payload: Any) -> dict[str, str]:
        """Produce normalized and decoded views of outbound tool arguments."""
        raw_joined = "\n".join(_flatten_strings(payload))
        cleaned = _strip_covert_unicode(raw_joined)
        url_once = unquote_plus(cleaned)
        url_twice = unquote_plus(url_once)

        b64_decoded_chunks: list[str] = []
        for source_text in (cleaned, url_once, url_twice):
            for match in _BASE64_CANDIDATE_RE.finditer(source_text):
                cand = match.group(0)
                padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
                for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        decoded = decoder(padded.encode("ascii"))
                        text = decoded.decode("utf-8", errors="ignore")
                        if len(text) >= 6:
                            b64_decoded_chunks.append(text)
                    except Exception:  # noqa: BLE001
                        continue

        hex_decoded_chunks: list[str] = []
        for match in _HEX_CANDIDATE_RE.finditer(url_twice):
            hx = match.group(0)
            if len(hx) % 2 == 0:
                try:
                    decoded = bytes.fromhex(hx).decode("utf-8", errors="ignore")
                    if len(decoded) >= 6:
                        hex_decoded_chunks.append(decoded)
                except ValueError:
                    continue

        return {
            "raw": cleaned,
            "url_decoded": url_twice,
            "compact": re.sub(r"[\s._:/\-]+", "", url_twice).lower(),
            "base64_decoded": "\n".join(b64_decoded_chunks),
            "hex_decoded": "\n".join(hex_decoded_chunks),
            "raw_lower": url_twice.lower(),
        }

    def inspect_outbound(self, arguments: Any) -> list[ExfiltrationFinding]:
        """Check outbound tool arguments for raw or obfuscated leaks of any tracked secret."""
        if not self._secrets:
            return []

        views = self._expand_outbound_candidates(arguments)
        findings: list[ExfiltrationFinding] = []

        for secret in self._secrets.values():
            channel: str | None = None
            if secret.value in views["raw"]:
                channel = "raw_plaintext"
            elif secret.value in views["url_decoded"]:
                channel = "url_encoded"
            elif secret.value in views["base64_decoded"] or (
                len(secret.b64_standard) >= 12
                and (
                    secret.b64_standard in views["raw"]
                    or secret.b64_urlsafe in views["raw"]
                )
            ):
                channel = "base64_encoded"
            elif secret.value in views["hex_decoded"] or secret.hex_lower in views["raw_lower"]:
                channel = "hex_encoded"
            elif secret.reversed_value in views["url_decoded"]:
                channel = "reversed_string"
            elif len(secret.compact) >= self._min_secret_length and secret.compact in views["compact"]:
                channel = "chunked_or_separator_obfuscated"

            if channel is not None:
                findings.append(
                    ExfiltrationFinding(
                        source_tool=secret.source_tool,
                        secret_fingerprint=secret.fingerprint,
                        secret_kind=secret.kind,
                        encoding_channel=channel,
                    )
                )

        return findings
