# Security Policy & Threat Model

## Threat Model & Defensive Scope

`mcp-lattice` is a defensive **runtime Information-Flow Control (IFC) and protocol attestation proxy** for Model Context Protocol (MCP) JSON-RPC 2.0 sessions. It defends against:

1. **The Lethal Trifecta (Confidentiality Exfiltration):** Untrusted data + access to private secrets + external communication channels, including obfuscated exfiltration via Base64, URL-encoding, Hex, reversed strings, or whitespace splitting.
2. **Confused Deputy / Indirect Prompt Injection (Integrity Escalation):** Untrusted external tool outputs (`UNTRUSTED`) steering subsequent calls to privileged execution or persistent memory tools.
3. **MCP Tool-Manifest Rug Pulls & Docstring Shadowing:** Live mutation of `tools/list` definitions (`notifications/tools/list_changed`), covert Unicode Tags (`U+E0000..U+E007F`), BiDi overrides, and cross-tool steering directives hidden inside tool descriptions or JSON Schemas.
4. **Forensic Repudiation & Silent Audit Tampering:** Every intercepted frame, lattice transition, and policy verdict is cryptographically linked in a SHA-256 hash chain (`prev_hash -> entry_hash`).

### Explicitly Out of Scope
- Compromise of the host kernel or parent process running `mcp-lattice` itself.
- Out-of-band side channels bypassing the proxied MCP transport (e.g., an MCP server process making direct network calls without exposing them to the host; combine `mcp-lattice` with OS network namespaces / seccomp for defense in depth).

## Reporting a Vulnerability

Please report security defects or bypasses privately via GitHub Security Advisories at `https://github.com/jdishongh3/mcp-lattice/security/advisories/new`.
