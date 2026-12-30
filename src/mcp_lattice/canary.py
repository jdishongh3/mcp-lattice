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
import html
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, unquote_plus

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
_COMPACT_RE = re.compile(r"[\s._:/\-]+")
_ALNUM_STRIP_RE = re.compile(r"[^a-z0-9]+")
_WS_RE = re.compile(r"\s+")
_COVERT_CODEPOINTS = frozenset({0x00AD, 0x034F, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF})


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
    has_lower = has_upper = has_digit = has_sym = False
    for c in token:
        if c.islower():
            has_lower = True
        elif c.isupper():
            has_upper = True
        elif c.isdigit():
            has_digit = True
        elif not c.isalnum():
            has_sym = True
    return (has_lower + has_upper + has_digit + has_sym) >= 3


def _strip_covert_unicode(text: str) -> str:
    if text.isascii():
        return text
    cleaned: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            continue
        if cp in _COVERT_CODEPOINTS:
            continue
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            continue
        cleaned.append(ch)
    return unicodedata.normalize("NFKC", "".join(cleaned))


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            out.append(cur)
        elif isinstance(cur, dict):
            # Push in reverse so output order stays deterministic
            items = list(cur.items())
            for k, v in reversed(items):
                stack.append(v)
                stack.append(k)
        elif isinstance(cur, (list, tuple)):
            for item in reversed(cur):
                stack.append(item)
        elif isinstance(cur, (set, frozenset)):
            for item in sorted((str(x) for x in cur), reverse=True):
                stack.append(item)
        elif cur is not None:
            out.append(str(cur))
    return out


def _compute_b64_phase_cores(raw_bytes: bytes) -> tuple[str, ...]:
    """
    Compute phase-0, phase-1, and phase-2 invariant Base64 interior substrings
    (standard and URL-safe) that are guaranteed to appear verbatim inside any
    Base64-encoded payload containing `raw_bytes` at any byte offset.
    """
    n = len(raw_bytes)
    if n < 6:
        return ()
    cores: list[str] = []
    seen: set[str] = set()
    for offset, start_idx in ((0, 0), (1, 2), (2, 3)):
        prefixed = (b"\x00" * offset) + raw_bytes
        total = offset + n
        full_chars = 4 * (total // 3)
        rem = total % 3
        end_idx = full_chars + (1 if rem == 1 else (2 if rem == 2 else 0))
        if end_idx - start_idx < 12:
            continue
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            core = encoder(prefixed).decode("ascii")[start_idx:end_idx]
            if core not in seen:
                seen.add(core)
                cores.append(core)
    return tuple(cores)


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
    alnum_compact: str = ""
    alnum_compact_rev: str = ""
    b64_cores: tuple[str, ...] = ()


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
        if isinstance(min_secret_length, bool) or not isinstance(min_secret_length, int) or min_secret_length < 1:
            raise ValueError("min_secret_length must be an integer >= 1")
        if (
            isinstance(min_shannon_entropy, bool)
            or not isinstance(min_shannon_entropy, (int, float))
            or not math.isfinite(min_shannon_entropy)
            or min_shannon_entropy < 0.0
        ):
            raise ValueError("min_shannon_entropy must be a finite number >= 0.0")
        self._min_secret_length = min_secret_length
        self._min_shannon_entropy = float(min_shannon_entropy)
        self._secrets: dict[str, TrackedSecret] = {}
        self._needs_b64_decode_fallback = False
        self._high_entropy_re = (
            _HIGH_ENTROPY_TOKEN_RE
            if min_secret_length >= 10
            else re.compile(rf"[A-Za-z0-9_\-/+=!@#$%^&*~]{{{min_secret_length},128}}")
        )
        self._min_b64_len = 12 if min_secret_length >= 10 else max(8, (min_secret_length * 4) // 3)
        self._b64_cand_re = (
            _BASE64_CANDIDATE_RE
            if min_secret_length >= 10
            else re.compile(rf"[A-Za-z0-9+/_-]{{{self._min_b64_len},}}={{0,2}}")
        )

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
        val_lower = val.lower()
        compact = _COMPACT_RE.sub("", val_lower)
        alnum_compact = _ALNUM_STRIP_RE.sub("", val_lower)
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
            alnum_compact=alnum_compact,
            alnum_compact_rev=alnum_compact[::-1],
            b64_cores=_compute_b64_phase_cores(raw_bytes),
        )
        self._secrets[fp] = entry
        if not entry.b64_cores:
            self._needs_b64_decode_fallback = True
        return entry

    def _maybe_register_high_entropy(
        self, token: str, *, source_tool: str, discovered_fps: list[str]
    ) -> None:
        if len(token) < self._min_secret_length:
            return
        if token.startswith("http") or ("/" in token and token.count("/") >= 3):
            return
        if _has_mixed_char_classes(token) and shannon_entropy(token) >= self._min_shannon_entropy:
            reg = self._register_secret(
                token, source_tool=source_tool, kind="high_entropy_secret"
            )
            if reg is not None:
                discovered_fps.append(reg.fingerprint)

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

            for match in self._high_entropy_re.finditer(blob):
                token = match.group(0)
                self._maybe_register_high_entropy(
                    token, source_tool=source_tool, discovered_fps=discovered_fps
                )
                # Also extract RHS secret values from `key=VALUE` assignments (e.g. .env/vault lines)
                stripped_eq = token.rstrip("=")
                if "=" in stripped_eq:
                    _, rhs = token.split("=", 1)
                    if rhs and rhs != token:
                        self._maybe_register_high_entropy(
                            rhs, source_tool=source_tool, discovered_fps=discovered_fps
                        )

        return sorted(set(discovered_fps))

    def _expand_outbound_candidates(self, payload: Any) -> dict[str, str]:
        """Produce normalized and decoded views of outbound tool arguments."""
        raw_joined = "\n".join(_flatten_strings(payload))
        cleaned = _strip_covert_unicode(raw_joined)

        # Preserve literal '+' for Base64 haystacks via RFC 3986 unquote (never unquote_plus)
        if "%" in cleaned:
            pct_once = unquote(cleaned)
            pct_twice = unquote(pct_once) if "%" in pct_once else pct_once
        else:
            pct_once = cleaned
            pct_twice = cleaned

        if "%" in cleaned or "+" in cleaned:
            url_once = unquote_plus(cleaned)
            url_twice = unquote_plus(url_once) if ("%" in url_once or "+" in url_once) else url_once
        else:
            url_once = cleaned
            url_twice = cleaned

        normalized = html.unescape(url_twice) if "&" in url_twice else url_twice
        if not normalized.isascii():
            normalized = _strip_covert_unicode(normalized)

        pct_norm = html.unescape(pct_twice) if "&" in pct_twice else pct_twice
        if not pct_norm.isascii():
            pct_norm = _strip_covert_unicode(pct_norm)

        # For all secrets >= 10 bytes, phase-0/1/2 b64_cores guarantee exact C-speed matching
        # in b64_haystack without regex decoding. Keep decode fallback only for shorter secrets.
        b64_decoded = ""
        if self._needs_b64_decode_fallback:
            source_texts = tuple(dict.fromkeys((cleaned, pct_norm, normalized)))
            seen_cands: set[str] = set()
            b64_decoded_chunks: list[str] = []
            for source_text in source_texts:
                for match in self._b64_cand_re.finditer(source_text):
                    full_cand = match.group(0)
                    cands = [full_cand]
                    if "/" in full_cand:
                        cands.extend(seg for seg in full_cand.split("/") if len(seg) >= self._min_b64_len)
                    for cand in cands:
                        if cand in seen_cands:
                            continue
                        seen_cands.add(cand)
                        padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
                        decoder = (
                            base64.urlsafe_b64decode
                            if ("-" in cand or "_" in cand)
                            else base64.b64decode
                        )
                        try:
                            decoded = decoder(padded.encode("ascii"))
                            text = decoded.decode("utf-8", errors="ignore")
                            if len(text) >= 6:
                                b64_decoded_chunks.append(text)
                        except Exception:  # noqa: BLE001
                            continue
            b64_decoded = "\n".join(b64_decoded_chunks)

        b64_haystack = _WS_RE.sub("", pct_norm)
        if normalized != pct_norm:
            b64_haystack = b64_haystack + "\n" + _WS_RE.sub("", normalized)

        norm_lower = normalized.lower()
        return {
            "raw": cleaned,
            "url_decoded": normalized,
            "b64_haystack": b64_haystack,
            "compact": _COMPACT_RE.sub("", norm_lower),
            "alnum_compact": _ALNUM_STRIP_RE.sub("", norm_lower),
            "base64_decoded": b64_decoded,
            "raw_lower": norm_lower,
        }

    def inspect_outbound(self, arguments: Any) -> list[ExfiltrationFinding]:
        """Check outbound tool arguments for raw or obfuscated leaks of any tracked secret."""
        if not self._secrets:
            return []

        views = self._expand_outbound_candidates(arguments)
        raw_view = views["raw"]
        url_view = views["url_decoded"]
        b64_haystack = views["b64_haystack"]
        b64_decoded = views["base64_decoded"]
        raw_lower = views["raw_lower"]
        compact_view = views["compact"]
        alnum_view = views["alnum_compact"]
        findings: list[ExfiltrationFinding] = []

        for secret in self._secrets.values():
            channel: str | None = None
            if secret.value in raw_view:
                channel = "raw_plaintext"
            elif secret.value in url_view:
                channel = "url_encoded"
            elif (
                (b64_decoded and secret.value in b64_decoded)
                or (
                    len(secret.b64_standard) >= self._min_b64_len
                    and (
                        secret.b64_standard in b64_haystack
                        or secret.b64_urlsafe in b64_haystack
                    )
                )
                or any(core in b64_haystack for core in secret.b64_cores)
            ):
                channel = "base64_encoded"
            elif (
                secret.hex_lower in raw_lower
                or secret.hex_lower in compact_view
                or secret.hex_lower in alnum_view
            ):
                channel = "hex_encoded"
            elif secret.reversed_value in url_view or (
                len(secret.alnum_compact_rev) >= self._min_secret_length
                and secret.alnum_compact_rev in alnum_view
            ):
                channel = "reversed_string"
            elif (
                len(secret.compact) >= self._min_secret_length
                and secret.compact in compact_view
            ) or (
                len(secret.alnum_compact) >= self._min_secret_length
                and secret.alnum_compact in alnum_view
            ):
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
