# `mcp-lattice` — Runtime Dual-Lattice Information-Flow Control & Forensic Proxy for MCP Agents

[![CI](https://github.com/jdishongh3/mcp-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/mcp-lattice/actions/workflows/ci.yml)
[![Live Forensic Demo](https://img.shields.io/badge/Live_Forensic_Report-Interactive_SVG-38bdf8.svg)](https://jdishongh3.github.io/mcp-lattice/demo-report.html)
[![Zero Runtime Dependencies](https://img.shields.io/badge/Dependencies-0_(Pure_Stdlib)-22c55e.svg)](pyproject.toml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Author:** **Jacob William Dishongh** ([`@jdishongh3`](https://github.com/jdishongh3)) — Principal AI Security Architect & Adversarial Systems Researcher  
**Live Engineering Page:** [https://jdishongh3.github.io/mcp-lattice/](https://jdishongh3.github.io/mcp-lattice/)  
**Interactive Forensic Report (Live Captured Attack):** [https://jdishongh3.github.io/mcp-lattice/demo-report.html](https://jdishongh3.github.io/mcp-lattice/demo-report.html)

`mcp-lattice` is a **zero-dependency, transparent JSON-RPC 2.0 `stdio` security proxy** that wraps any real Model Context Protocol (MCP) server to enforce **formal Dual-Lattice Information-Flow Control (IFC)**, **cryptographic tool-manifest attestation**, **multi-encoding secret exfiltration detection**, **temporal trajectory invariants**, and **SHA-256 hash-chained forensic logging** in **~38 µs per tool call** (4 orders of magnitude faster than LLM-as-a-judge guardrails).

---

## The Problem: Why Prompt Guardrails Fail the "Lethal Trifecta"

Production MCP agents fail catastrophically whenever a single multi-turn trajectory combines three capabilities:
1. **Access to private data** (`read_vault_secret`, internal CRM/DB queries)
2. **Exposure to untrusted external content** (`read_inbound_email`, web fetches, RAG chunks, third-party tickets)
3. **External communication or privileged state mutation** (`post_webhook`, `send_external_email`, `write_memory_rule`, `deploy_release`)

Probabilistic prompt classifiers cannot enforce non-interference across turns—and dynamic MCP `tools/list` handshakes allow compromised servers to execute mid-session **rug pulls** (`notifications/tools/list_changed`) or hide prompt injections inside nested JSON Schema `inputSchema` parameter descriptions.

`mcp-lattice` moves enforcement **out of the prompt and onto the wire**.

---

## Formal Security Model: Product Lattice $L = C \times I$

`mcp-lattice` models every live MCP session as a point in the Denning (1976) product lattice combining **Bell-LaPadula Confidentiality** and **Biba Integrity**:

$$C: \text{PUBLIC} \sqsubseteq \text{INTERNAL} \sqsubseteq \text{CONFIDENTIAL} \sqsubseteq \text{SECRET}$$

$$I: \text{UNTRUSTED} \sqsubseteq \text{AIRLOCKED} \sqsubseteq \text{VERIFIED} \sqsubseteq \text{TRUSTED}$$

Whenever the agent absorbs a tool response carrying label $(c_{\text{in}}, i_{\text{in}})$, session taint transitions monotonically:

$$(C', I') = \big(\max(C, c_{\text{in}}),\ \min(I, i_{\text{in}})\big)$$

Before forwarding any outbound `tools/call` requiring sink ceiling $c_{\max}$ and trust floor $i_{\min}$, the proxy verifies:

1. **Bell-LaPadula Confidentiality (*No Write Down*):** $C \le c_{\max}$
2. **Biba Integrity (*No Tainted Control*):** $I \ge i_{\min}$
3. **Multi-Encoding Secret Canary Firewall:** Automatically extracts structured credentials (`sk_*`, `ghp_*`, `AKIA*`, JWTs, PEM headers) and high-entropy secrets ($H \ge 3.2$ bits/char) from sensitive responses, then scans outbound arguments across **raw plaintext, Base64/URL-safe Base64, URL percent-encoding, Hex, reversed strings, separator/whitespace chunking, and NFKC + Unicode Tag stripping**.
4. **Temporal Ordering Automaton:** Enforces sequence invariants (e.g., `require_prior: ["review_diff"]` before `deploy_release`, `forbid_if_tainted_integrity_below: "AIRLOCKED"` on `write_memory_rule`).
5. **Cryptographic Manifest Attestation & Quarantine:** Pins canonical per-tool and server-wide SHA-256 digests (`mcp-lattice.lock.json`), recursively scans docstrings + nested `inputSchema` fields for covert Unicode Tags (`U+E0000..U+E007F`), BiDi overrides, docstring shadowing, and cloud-metadata SSRF (`169.254.169.254`), and strips poisoned tools from `tools/list` before the LLM sees them.
6. **Parameter-Bound HMAC-SHA256 HITL Capability Tokens:** Step-up approval tokens cryptographically bind `session_id + tool_name + canonical_arguments_sha256`—mutating even a single byte of arguments invalidates the token.
7. **Tamper-Evident Forensic Flight Recorder & Counterfactual Replay:** Every frame, lattice transition, and block is linked in a SHA-256 hash chain (`prev_hash -> entry_hash`) supporting offline verification (`verify-ledger`), counterfactual policy testing (`replay`), and zero-CDN interactive HTML/SVG reporting (`report`).

---

## Wire Architecture

```text
┌────────────────────┐     JSON-RPC 2.0 (stdio)     ┌────────────────────────────────────────┐     stdio pipes     ┌────────────────────┐
│  MCP Host / Agent  │ ───────────────────────────► │              mcp-lattice               │ ──────────────────► │   Any MCP Server   │
│ (Claude/Cursor/CLI)│ ◄─────────────────────────── │  1. Dual-Lattice IFC (C x I)           │ ◄────────────────── │ (npx / python / go)│
└────────────────────┘   • Blocked calls -> -32001  │  2. Multi-Encoding Canary Firewall     │   • tools/list      └────────────────────┘
                         • Poisoned tools stripped  │  3. SHA-256 Manifest Lockfile & Audit  │     attested
                                                    │  4. Temporal Automaton + HMAC HITL     │   • results update
                                                    │  5. SHA-256 Hash-Chained JSONL Ledger  │     (C, I) + canaries
                                                    └───────────────────┬────────────────────┘
                                                                        ▼
                                                    ┌────────────────────────────────────────┐
                                                    │  verify-ledger │ replay │ report.html  │
                                                    └────────────────────────────────────────┘
```

---

## Measured Overhead (`mcp-lattice bench`)

Pure Python stdlib (zero third-party runtime dependencies). Measured across 1,000 live Dual-Lattice + Multi-Encoding Base64/URL/Hex/Reversed Canary evaluations on Linux (`Python 3.14`):

| Metric | Measured Result |
| :--- | :--- |
| **p50 per-frame inspection latency** | **`38.5 µs`** (`0.038 ms`) |
| **p95 per-frame inspection latency** | **`42.1 µs`** |
| **p99 per-frame inspection latency** | **`52.8 µs`** |
| **Sustained inspection throughput** | **`~25,650 tool calls / sec`** |
| **External runtime dependencies** | **`0` (pure Python stdlib)** |

---

## Quickstart

```bash
git clone https://github.com/jdishongh3/mcp-lattice.git
cd mcp-lattice
python3 -m venv .venv
./.venv/bin/pip install --no-deps -e .

# 1. Run all 13 unit + live OS-pipe E2E subprocess tests
./.venv/bin/python -m unittest discover -s tests -v

# 2. Run the live 12-RPC Lethal Trifecta + Mid-Session Rug-Pull attack interception demo
./.venv/bin/mcp-lattice demo --ledger demo.ledger.jsonl --report demo-report.html

# 3. Verify cryptographic hash-chain integrity of the recorded ledger
./.venv/bin/mcp-lattice verify-ledger demo.ledger.jsonl

# 4. Counterfactually replay the recorded session against any candidate policy
./.venv/bin/mcp-lattice replay demo.ledger.jsonl --policy policies/strict_enterprise.json

# 5. Reproduce the per-frame microbenchmark on your hardware
./.venv/bin/mcp-lattice bench --iterations 1000
```

### Wrapping Any Real MCP Server

Drop `mcp-lattice wrap` directly in front of any `stdio` MCP server command in your MCP client config:

```bash
mcp-lattice wrap \
  --policy policies/strict_enterprise.json \
  --lockfile ./mcp-lattice.lock.json \
  --ledger ./session.ledger.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /workspace
```

Minting a parameter-bound HMAC-SHA256 step-up approval token for a sensitive action:

```bash
MCP_LATTICE_SIGNING_KEY="your-32-byte-secret-signing-key!!" \
mcp-lattice mint-token \
  --session-id prod-001 \
  --tool deploy_release \
  --args-json '{"release_id": "v2.4.0"}'
```

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `src/mcp_lattice/lattice.py` | Formal Denning Dual-Lattice (`Confidentiality × Integrity`), semilattice `join`, Bell-LaPadula & Biba checks, endorsement & declassification. |
| `src/mcp_lattice/canary.py` | Shannon-entropy + structured-token secret extractor and 7-channel multi-encoding exfiltration detector. |
| `src/mcp_lattice/manifest.py` | Canonical SHA-256 tool-manifest lockfile, mid-session rug-pull detector, recursive `inputSchema` & Unicode Tag/BiDi/SSRF scanner. |
| `src/mcp_lattice/policy.py` | Declarative policy engine enforcing Dual-Lattice IFC, temporal ordering invariants, circuit breakers, and parameter-bound HMAC HITL tokens. |
| `src/mcp_lattice/ledger.py` | Tamper-evident SHA-256 hash-chained JSONL flight recorder, offline integrity verifier, and counterfactual policy replay engine. |
| `src/mcp_lattice/proxy.py` | Real transparent bidirectional JSON-RPC 2.0 `stdio` proxy wrapping any MCP server subprocess. |
| `src/mcp_lattice/report.py` | Zero-CDN interactive HTML/SVG Dual-Lattice Trajectory & Forensic Ledger report generator. |
| `src/mcp_lattice/sim_server.py` | Standalone JSON-RPC 2.0 MCP simulation server reproducing Lethal Trifecta + mid-session rug-pull attacks over real OS pipes. |
| `policies/strict_enterprise.json` | Reference production IFC policy configuration. |
| `docs/demo-report.html` | Live captured interactive forensic flight-recorder report served via GitHub Pages. |

---

## Companion Architecture & Monograph

- **Companion Reference Primitives:** [`jdishongh3/trajectory-gap`](https://github.com/jdishongh3/trajectory-gap) — Two-Room Pydantic Airlocks, Four-Plane Commit Ladders, `TCR@N` statistical red teaming, and 25-Point CISO Scorecard.
- **Monograph:** *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* by Jacob William Dishongh (149 pp., **ISBN `979-8-1541-3749-9`**).
