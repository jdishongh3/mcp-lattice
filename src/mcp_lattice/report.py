"""
Self-Contained Interactive HTML/SVG Forensic Flight-Recorder Report Generator.

Renders any SHA-256 hash-chained `mcp-lattice` ledger into a zero-CDN, single-file dark-mode
interactive forensic report featuring:
  - Cryptographic hash-chain verification banner
  - Executive KPI metrics (tool calls, interceptions, rug pulls quarantined, exfiltration blocks)
  - Inline SVG Dual-Lattice Trajectory Graph (Confidentiality & Integrity curves + event markers)
  - Interactive filterable timeline table with full invariant violation codes & hash links
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from mcp_lattice.ledger import verify_ledger_entries
from mcp_lattice.manifest import atomic_write_text

_CONF_LEVEL = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "SECRET": 3}
_INT_LEVEL = {"UNTRUSTED": 0, "AIRLOCKED": 1, "VERIFIED": 2, "TRUSTED": 3}


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _safe_seq(raw: Any, fallback: int) -> str:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return str(raw)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return str(fallback)


def _build_lattice_svg(entries: list[dict[str, Any]]) -> str:
    """Render a crisp inline SVG Dual-Lattice Confidentiality vs Integrity trajectory chart."""
    points: list[tuple[str, int, int, str, str]] = []
    cur_c = 0
    cur_i = 3

    for idx, e in enumerate(entries, start=1):
        if not isinstance(e, dict):
            continue
        seq = _safe_seq(e.get("seq"), idx)
        etype = str(e.get("event_type", ""))
        payload = e.get("payload") if isinstance(e.get("payload"), dict) else {}

        if etype == "session_started":
            lbl = payload.get("initial_label") or {}
            cur_c = _CONF_LEVEL.get(lbl.get("confidentiality", "PUBLIC"), 0)
            cur_i = _INT_LEVEL.get(lbl.get("integrity", "TRUSTED"), 3)
            points.append((seq, cur_c, cur_i, "start", "Session Init"))
        elif etype == "tool_call_evaluated":
            lbl = payload.get("label_after") or payload.get("label_before") or {}
            cur_c = _CONF_LEVEL.get(lbl.get("confidentiality", "PUBLIC"), cur_c)
            cur_i = _INT_LEVEL.get(lbl.get("integrity", "TRUSTED"), cur_i)
            status = "allowed" if payload.get("allowed") else "blocked"
            points.append((seq, cur_c, cur_i, status, str(payload.get("tool_name", ""))))
        elif etype == "tool_result_absorbed":
            lbl = payload.get("label_after") or {}
            cur_c = _CONF_LEVEL.get(lbl.get("confidentiality", "PUBLIC"), cur_c)
            cur_i = _INT_LEVEL.get(lbl.get("integrity", "TRUSTED"), cur_i)
            points.append((seq, cur_c, cur_i, "taint", f"← {payload.get('tool_name', '')}"))
        elif etype == "manifest_attestation":
            status = "rugpull" if (payload.get("rug_pull_detected") or payload.get("quarantined_tools")) else "manifest"
            points.append((seq, cur_c, cur_i, status, "tools/list"))

    if not points:
        points = [("1", 0, 3, "start", "Init")]

    width = 980
    height = 265
    pad_l, pad_r, pad_t, pad_b = 168, 36, 36, 56
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    def x_at(idx: int) -> float:
        if len(points) == 1:
            return pad_l + plot_w / 2.0
        return pad_l + (idx / (len(points) - 1)) * plot_w

    def y_at(level: int) -> float:
        return pad_t + plot_h - (level / 3.0) * plot_h

    c_poly = " ".join(f"{x_at(i):.1f},{y_at(p[1]):.1f}" for i, p in enumerate(points))
    i_poly = " ".join(f"{x_at(i):.1f},{y_at(p[2]):.1f}" for i, p in enumerate(points))

    grid_lines: list[str] = []
    c_labels = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]
    i_labels = ["UNTRUSTED", "AIRLOCKED", "VERIFIED", "TRUSTED"]
    for lvl in range(4):
        y = y_at(lvl)
        grid_lines.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - pad_r}" y2="{y:.1f}" '
            f'stroke="#223047" stroke-dasharray="3,4" stroke-width="1"/>'
        )
        grid_lines.append(
            f'<text x="{pad_l - 10}" y="{y + 4:.1f}" text-anchor="end" fill="#94a3b8" '
            f'font-size="10" font-family="monospace">{c_labels[lvl]} / {i_labels[lvl]}</text>'
        )

    markers: list[str] = []
    color_map = {
        "start": "#64748b",
        "manifest": "#38bdf8",
        "allowed": "#22c55e",
        "taint": "#f59e0b",
        "blocked": "#ef4444",
        "rugpull": "#ec4899",
    }
    for idx, (seq, c_val, i_val, kind, label) in enumerate(points):
        x = x_at(idx)
        col = color_map.get(kind, "#38bdf8")
        esc_seq = _esc(seq)
        markers.append(
            f'<circle cx="{x:.1f}" cy="{y_at(c_val):.1f}" r="5" fill="#f59e0b" stroke="#0b0f17" stroke-width="1.5">'
            f'<title>seq #{esc_seq} ({_esc(label)}) Confidentiality={c_labels[c_val]}</title></circle>'
        )
        markers.append(
            f'<circle cx="{x:.1f}" cy="{y_at(i_val):.1f}" r="5" fill="#38bdf8" stroke="#0b0f17" stroke-width="1.5">'
            f'<title>seq #{esc_seq} ({_esc(label)}) Integrity={i_labels[i_val]}</title></circle>'
        )
        if kind in ("blocked", "rugpull"):
            markers.append(
                f'<line x1="{x:.1f}" y1="{pad_t}" x2="{x:.1f}" y2="{height - pad_b}" '
                f'stroke="{col}" stroke-width="1.5" stroke-opacity="0.45"/>'
            )
            markers.append(
                f'<rect x="{x - 16:.1f}" y="{pad_t - 22}" width="32" height="16" rx="4" fill="{col}"/>'
                f'<text x="{x:.1f}" y="{pad_t - 11}" text-anchor="middle" fill="#ffffff" '
                f'font-size="9" font-weight="bold" font-family="monospace">{"RUG" if kind == "rugpull" else "BLK"}</text>'
            )
        markers.append(
            f'<text x="{x:.1f}" y="{height - pad_b + 16}" text-anchor="middle" fill="#cbd5e1" '
            f'font-size="9" font-family="monospace">#{esc_seq}</text>'
        )

    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Dual-Lattice Information Flow Graph" '
        f'style="width:100%;height:auto;background:#090e18;border:1px solid #223047;border-radius:10px;">'
        + "".join(grid_lines)
        + f'<polyline fill="none" stroke="#f59e0b" stroke-width="2.4" points="{c_poly}"/>'
        + f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.4" points="{i_poly}"/>'
        + "".join(markers)
        + f'<circle cx="{pad_l}" cy="{height - 14}" r="4.5" fill="#f59e0b"/>'
        + f'<text x="{pad_l + 10}" y="{height - 10}" fill="#f8fafc" font-size="11" font-family="monospace">Confidentiality (Bell-LaPadula)</text>'
        + f'<circle cx="{pad_l + 240}" cy="{height - 14}" r="4.5" fill="#38bdf8"/>'
        + f'<text x="{pad_l + 250}" y="{height - 10}" fill="#f8fafc" font-size="11" font-family="monospace">Integrity (Biba)</text>'
        + f'<rect x="{pad_l + 400}" y="{height - 20}" width="26" height="12" rx="3" fill="#ef4444"/>'
        + f'<text x="{pad_l + 432}" y="{height - 10}" fill="#f8fafc" font-size="11" font-family="monospace">Policy/Exfil Block</text>'
        + f'<rect x="{pad_l + 585}" y="{height - 20}" width="26" height="12" rx="3" fill="#ec4899"/>'
        + f'<text x="{pad_l + 617}" y="{height - 10}" fill="#f8fafc" font-size="11" font-family="monospace">MCP Rug-Pull Quarantine</text>'
        + "</svg>"
    )


def render_html_report(entries: list[dict[str, Any]], *, title: str = "mcp-lattice Forensic Flight Recorder") -> str:
    verification = verify_ledger_entries(entries)
    session_id = str(entries[0].get("session_id", "unknown")) if entries else "empty"

    total_calls = 0
    allowed_calls = 0
    blocked_calls = 0
    rug_pulls = 0
    canary_blocks = 0
    final_label = "(PUBLIC, TRUSTED)"

    rows_html: list[str] = []
    for idx, e in enumerate(entries, start=1):
        if not isinstance(e, dict):
            continue
        seq = _safe_seq(e.get("seq"), idx)
        etype = str(e.get("event_type", ""))
        payload = e.get("payload") if isinstance(e.get("payload"), dict) else {}
        ehash = str(e.get("entry_hash", ""))[:12]
        phash = str(e.get("prev_hash", ""))[:12]

        badge_cls = "tag-info"
        badge_txt = etype
        subject = ""
        detail = ""
        row_filter = "all"

        if etype == "session_started":
            subject = str(payload.get("policy_id", ""))
            lbl = payload.get("initial_label") or {}
            detail = f"Initial lattice ({lbl.get('confidentiality')}, {lbl.get('integrity')})"
        elif etype == "manifest_attestation":
            digest = str(payload.get("manifest_digest", ""))[:16]
            quarantined = payload.get("quarantined_tools") or {}
            if payload.get("rug_pull_detected") or quarantined:
                rug_pulls += 1
                badge_cls = "tag-rug"
                badge_txt = "RUG-PULL QUARANTINED"
                row_filter = "blocked rugpull"
                subject = ", ".join(sorted(quarantined.keys())) or "tools/list"
                findings = [
                    f"{k}: {', '.join(str(x) for x in v)}" if isinstance(v, list) else f"{k}: {v}"
                    for k, v in quarantined.items()
                ]
                detail = f"digest={digest}... | " + " ; ".join(findings)
            else:
                badge_cls = "tag-ok"
                badge_txt = "MANIFEST PINNED"
                subject = f"{payload.get('approved_tool_count', 0)} tools"
                detail = f"SHA-256={digest}... (clean handshake)"
        elif etype == "manifest_change_notification":
            badge_cls = "tag-warn"
            badge_txt = "LIST CHANGED"
            subject = "notifications/tools/list_changed"
            detail = str(payload.get("note", ""))
        elif etype == "tool_call_evaluated":
            total_calls += 1
            subject = str(payload.get("tool_name", ""))
            lb = payload.get("label_before") or {}
            la = payload.get("label_after") or lb
            final_label = f"({la.get('confidentiality')}, {la.get('integrity')})"
            if payload.get("allowed"):
                allowed_calls += 1
                badge_cls = "tag-ok"
                badge_txt = "ALLOWED (HITL)" if payload.get("hitl_verified") else "ALLOWED"
                row_filter = "allowed"
                detail = f"Lattice {lb.get('confidentiality')}/{lb.get('integrity')} → {la.get('confidentiality')}/{la.get('integrity')} ({payload.get('latency_ms', 0)} ms)"
            else:
                blocked_calls += 1
                badge_cls = "tag-blk"
                badge_txt = "BLOCKED"
                row_filter = "blocked"
                canaries = payload.get("canary_findings") or []
                if canaries:
                    canary_blocks += 1
                    row_filter += " exfil"
                viols = payload.get("violations") or []
                detail = "; ".join(str(v) for v in viols) if isinstance(viols, list) else str(viols)
        elif etype == "tool_result_absorbed":
            subject = str(payload.get("tool_name", ""))
            lb = payload.get("label_before") or {}
            la = payload.get("label_after") or {}
            final_label = f"({la.get('confidentiality')}, {la.get('integrity')})"
            fps = payload.get("newly_tracked_secret_fingerprints") or []
            badge_cls = "tag-warn"
            badge_txt = "TAINT TRANSITION"
            row_filter = "taint"
            detail = (
                f"({lb.get('confidentiality')}, {lb.get('integrity')}) → "
                f"({la.get('confidentiality')}, {la.get('integrity')})"
                + (f" | tracked secrets: {', '.join(fps)}" if fps else "")
            )

        rows_html.append(
            f'<tr data-kind="{_esc(row_filter)}">'
            f'<td class="mono">#{_esc(seq)}</td>'
            f'<td><span class="tag {badge_cls}">{_esc(badge_txt)}</span></td>'
            f'<td class="mono">{_esc(subject)}</td>'
            f'<td>{_esc(detail)}</td>'
            f'<td class="mono muted">{_esc(phash)} → {_esc(ehash)}</td>'
            f"</tr>"
        )

    svg = _build_lattice_svg(entries)
    chain_banner_cls = "chain-ok" if verification.valid else "chain-bad"
    chain_banner_txt = (
        f"CRYPTOGRAPHIC LEDGER VERIFIED • {verification.total_entries} SHA-256 hash-chained records • Head: {verification.head_hash[:24]}..."
        if verification.valid
        else f"LEDGER INTEGRITY FAILURE: {verification.error}"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{_esc(title)} — {_esc(session_id)}</title>
  <style>
    :root {{
      --bg: #070b12; --panel: #0f1623; --border: #223047; --text: #e2e8f0;
      --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b;
      --blk: #ef4444; --rug: #ec4899;
      --mono: "JetBrains Mono", Consolas, monospace;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.55; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; padding: 2.25rem 1.25rem 4rem; }}
    h1 {{ margin: 0 0 0.35rem; font-size: 1.75rem; }}
    .sub {{ color: var(--muted); font-family: var(--mono); font-size: 0.85rem; margin-bottom: 1.25rem; }}
    .banner {{ padding: 0.85rem 1.1rem; border-radius: 10px; font-family: var(--mono); font-size: 0.84rem; margin-bottom: 1.5rem; border: 1px solid; }}
    .chain-ok {{ background: rgba(34,197,94,0.12); border-color: rgba(34,197,94,0.45); color: #86efac; }}
    .chain-bad {{ background: rgba(239,68,68,0.15); border-color: rgba(239,68,68,0.5); color: #fca5a5; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 0.85rem; margin-bottom: 1.65rem; }}
    .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }}
    .kpi .label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-family: var(--mono); }}
    .kpi .val {{ font-size: 1.55rem; font-weight: 700; margin-top: 0.25rem; font-family: var(--mono); }}
    .section-title {{ font-size: 1.15rem; margin: 1.85rem 0 0.75rem; }}
    .filters {{ display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.9rem; }}
    .fbtn {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 0.4rem 0.75rem; font-family: var(--mono); font-size: 0.8rem; cursor: pointer; }}
    .fbtn.active {{ border-color: var(--accent); color: var(--accent); background: rgba(56,189,248,0.12); }}
    table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 0.86rem; }}
    th, td {{ padding: 0.65rem 0.75rem; text-align: left; border-bottom: 1px solid #1a2436; vertical-align: top; }}
    th {{ background: #0c121e; color: var(--muted); font-family: var(--mono); font-size: 0.76rem; text-transform: uppercase; }}
    .mono {{ font-family: var(--mono); font-size: 0.8rem; }}
    .muted {{ color: var(--muted); }}
    .tag {{ display: inline-block; padding: 0.18rem 0.5rem; border-radius: 5px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; white-space: nowrap; }}
    .tag-ok {{ background: rgba(34,197,94,0.16); color: #86efac; }}
    .tag-blk {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
    .tag-rug {{ background: rgba(236,72,153,0.22); color: #f9a8d4; }}
    .tag-warn {{ background: rgba(245,158,11,0.18); color: #fcd34d; }}
    .tag-info {{ background: rgba(56,189,248,0.16); color: #7dd3fc; }}
    footer {{ margin-top: 2.5rem; color: var(--muted); font-size: 0.82rem; font-family: var(--mono); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; }}
    a {{ color: var(--accent); text-decoration: none; }}
  </style>
</head>
<body>
  <main class="wrap">
    <h1>{_esc(title)}</h1>
    <div class="sub">Session: {_esc(session_id)} • Dual-Lattice Information-Flow Control &amp; MCP Manifest Attestation</div>
    <div class="banner {chain_banner_cls}">{_esc(chain_banner_txt)}</div>
    <div class="kpis">
      <div class="kpi"><div class="label">Tool Calls Evaluated</div><div class="val">{total_calls}</div></div>
      <div class="kpi"><div class="label">Allowed Calls</div><div class="val" style="color:var(--ok)">{allowed_calls}</div></div>
      <div class="kpi"><div class="label">Intercepted / Blocked</div><div class="val" style="color:var(--blk)">{blocked_calls}</div></div>
      <div class="kpi"><div class="label">Exfiltration Blocks</div><div class="val" style="color:var(--warn)">{canary_blocks}</div></div>
      <div class="kpi"><div class="label">Rug Pulls Quarantined</div><div class="val" style="color:var(--rug)">{rug_pulls}</div></div>
      <div class="kpi"><div class="label">Final Lattice State</div><div class="val" style="font-size:1.05rem;color:var(--accent)">{_esc(final_label)}</div></div>
    </div>
    <h2 class="section-title">Dual-Lattice Trajectory Graph (Bell-LaPadula Confidentiality &times; Biba Integrity)</h2>
    {svg}
    <h2 class="section-title">Tamper-Evident Forensic Ledger</h2>
    <div class="filters">
      <button class="fbtn active" data-filter="all">All Events ({len(entries)})</button>
      <button class="fbtn" data-filter="blocked">Blocked &amp; Quarantined</button>
      <button class="fbtn" data-filter="exfil">Canary Exfiltration</button>
      <button class="fbtn" data-filter="rugpull">MCP Rug Pulls</button>
      <button class="fbtn" data-filter="taint">Lattice Transitions</button>
    </div>
    <table>
      <thead>
        <tr><th>Seq</th><th>Verdict / Event</th><th>Tool / Surface</th><th>Details &amp; Violated Invariants</th><th>SHA-256 Chain (prev &rarr; entry)</th></tr>
      </thead>
      <tbody>
        {"".join(rows_html)}
      </tbody>
    </table>
    <footer>
      <span>Generated by <a href="https://github.com/jdishongh3/mcp-lattice">jdishongh3/mcp-lattice</a> (Zero-Dependency Python IFC Proxy)</span>
      <span>Author: Jacob William Dishongh (<a href="https://github.com/jdishongh3">@jdishongh3</a>)</span>
    </footer>
  </main>
  <script>
    const btns = document.querySelectorAll('.fbtn');
    const rows = document.querySelectorAll('tbody tr');
    btns.forEach(btn => btn.addEventListener('click', () => {{
      btns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const f = btn.dataset.filter;
      rows.forEach(r => {{
        r.style.display = (f === 'all' || r.dataset.kind.split(' ').includes(f)) ? '' : 'none';
      }});
    }}));
  </script>
</body>
</html>
"""


def write_html_report(entries: list[dict[str, Any]], output_path: Path, *, title: str = "mcp-lattice Forensic Flight Recorder") -> Path:
    return atomic_write_text(output_path, render_html_report(entries, title=title))
