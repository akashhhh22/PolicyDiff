"""Self-contained HTML matrix report renderer for PolicyDiff v1.0.0 reports."""

from __future__ import annotations

import html
import json
from typing import Any

_ROLES = ("operator", "auditor", "guest")
_SERVICES = ("status", "control")


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _tone_for_expectation(exp_result: str) -> str:
    if exp_result == "match":
        return "green"
    if exp_result in ("unintended_grant", "lost_required_connection"):
        return "red"
    return "amber"


def _tone_for_verdict(verdict: str) -> str:
    if verdict == "allowed":
        return "green"
    if verdict == "denied":
        return "slate"
    return "amber"


def _tone_for_outcome(outcome: str) -> str:
    if outcome == "pass":
        return "green"
    if outcome == "regression":
        return "red"
    return "amber"


def _format_policy_id(policy_id: int | None) -> str:
    if policy_id is None:
        return "null"
    return f"{policy_id} (0x{policy_id:08x})"


def _render_run_card(title: str, run: dict[str, Any]) -> str:
    issue = run.get("preflight_issue")
    issue_html = ""
    if issue is not None:
        err = issue.get("error") or {}
        issue_html = (
            f'<div class="alert amber">'
            f'<strong>Preflight Issue ({_esc(issue.get("reason"))}):</strong> '
            f'<code>{_esc(err.get("code"))}</code> &mdash; {_esc(err.get("detail"))}'
            f"</div>"
        )
    return (
        f'<section class="card">'
        f"<h2>{_esc(title)}</h2>"
        f'<dl class="meta-grid">'
        f"<dt>Image Label</dt><dd><code>{_esc(run.get('image_label'))}</code></dd>"
        f"<dt>Boot ID</dt><dd><code>{_esc(run.get('boot_id') or 'null')}</code></dd>"
        f"<dt>QNX Version</dt><dd><code>{_esc(run.get('qnx_version') or 'null')}</code></dd>"
        f"<dt>Policy ID</dt><dd><code>{_esc(_format_policy_id(run.get('policy_id')))}</code></dd>"
        f"</dl>"
        f"{issue_html}"
        f"</section>"
    )


def _render_obs_detail(boot_name: str, obs: dict[str, Any], raw: dict[str, Any] | None) -> str:
    err = obs.get("error")
    err_html = "<em>none</em>"
    if err:
        err_html = f"<code>{_esc(err.get('code'))}</code>: {_esc(err.get('detail'))}"
    raw_block = ""
    if raw:
        pretty = json.dumps(raw, indent=2)
        raw_block = (
            f'<div class="raw-box">'
            f'<div class="raw-title">Raw { _esc(boot_name) } probe &amp; pidin trace</div>'
            f"<pre>{_esc(pretty)}</pre>"
            f"</div>"
        )
    return (
        f'<div class="obs-block">'
        f"<h4>{_esc(boot_name)}</h4>"
        f'<dl class="meta-grid compact">'
        f"<dt>Verdict</dt><dd><code>{_esc(obs.get('verdict'))}</code></dd>"
        f"<dt>Phase</dt><dd><code>{_esc(obs.get('phase'))}</code></dd>"
        f"<dt>Reason</dt><dd><code>{_esc(obs.get('reason') or 'null')}</code></dd>"
        f"<dt>Instance</dt><dd><code>{_esc(obs.get('service_instance_id') or 'null')}</code></dd>"
        f"<dt>Error</dt><dd>{err_html}</dd>"
        f"</dl>"
        f"{raw_block}"
        f"</div>"
    )


def render_html_report(
    report: dict[str, Any],
    *,
    raw_evidence: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Render a self-contained HTML matrix report from a v1.0.0 PolicyDiff report."""
    summary = report["summary"]
    outcome = summary["outcome"]
    outcome_tone = _tone_for_outcome(outcome)
    data_kind = report["data_kind"]
    incomplete_flag = summary["has_incomplete_evidence"]

    edge_map: dict[str, dict[str, Any]] = {
        edge["edge_id"]: edge for edge in report["edges"]
    }

    matrix_rows: list[str] = []
    detail_rows: list[str] = []

    for role in _ROLES:
        cells: list[str] = [f"<th><code>pd_{_esc(role)}_t</code></th>"]
        for svc in _SERVICES:
            edge_id = f"{role}.{svc}"
            edge = edge_map[edge_id]
            comp = edge["comparison"]
            exp_res = comp["expectation_result"]
            base_chg = comp["baseline_change"]
            tone = _tone_for_expectation(exp_res)
            b_verdict = edge["baseline"]["verdict"]
            c_verdict = edge["candidate"]["verdict"]

            cells.append(
                f'<td class="matrix-cell tone-{tone}">'
                f'<div class="cell-head">'
                f'<span class="edge-name"><code>{_esc(edge_id)}</code></span>'
                f'<span class="pill {tone}">{_esc(exp_res)}</span>'
                f"</div>"
                f'<div class="cell-meta">'
                f"Expected: <strong>{_esc(edge['expected_access'])}</strong> &middot; "
                f"Diff: <code>{_esc(base_chg)}</code>"
                f"</div>"
                f'<div class="cell-verdicts">'
                f'<span class="pill {_tone_for_verdict(b_verdict)}">B: {_esc(b_verdict)}</span>'
                f' &rarr; '
                f'<span class="pill {_tone_for_verdict(c_verdict)}">C: {_esc(c_verdict)}</span>'
                f"</div>"
                f"</td>"
            )

            b_raw = (raw_evidence or {}).get("baseline", {}).get(edge_id)
            c_raw = (raw_evidence or {}).get("candidate", {}).get(edge_id)
            c_err = edge["candidate"].get("error") or {}
            summary_err = (
                f"{c_err.get('code')}: {c_err.get('detail')}"
                if c_err
                else "Verified IPC reply"
            )

            detail_rows.append(
                f"<tr>"
                f"<td><code>{_esc(edge_id)}</code></td>"
                f"<td><code>{_esc(edge['expected_access'])}</code></td>"
                f'<td><span class="pill {_tone_for_verdict(b_verdict)}">{_esc(b_verdict)}</span></td>'
                f'<td><span class="pill {_tone_for_verdict(c_verdict)}">{_esc(c_verdict)}</span></td>'
                f'<td><span class="pill {tone}">{_esc(exp_res)}</span></td>'
                f"<td><code>{_esc(base_chg)}</code></td>"
                f"<td>"
                f"<details>"
                f"<summary>{_esc(summary_err)}</summary>"
                f'<div class="detail-grid">'
                f"{_render_obs_detail('Baseline', edge['baseline'], b_raw)}"
                f"{_render_obs_detail('Candidate', edge['candidate'], c_raw)}"
                f"</div>"
                f"</details>"
                f"</td>"
                f"</tr>"
            )
        matrix_rows.append("<tr>" + "".join(cells) + "</tr>")

    demo_banner = ""
    if data_kind == "synthetic_demo":
        demo_banner = '<span class="pill amber">SYNTHETIC DEMO</span>'
    else:
        demo_banner = '<span class="pill green">LIVE GUEST RUN</span>'

    incomplete_badge = (
        '<span class="pill amber">INCOMPLETE EVIDENCE</span>'
        if incomplete_flag
        else '<span class="pill slate">COMPLETE EVIDENCE</span>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PolicyDiff Report &mdash; {_esc(outcome.upper())}</title>
<style>
  :root {{
    --bg: #0f172a;
    --panel: #111c33;
    --border: #233252;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --green-bg: #064e3b;
    --green-fg: #6ee7b7;
    --green-bd: #10b981;
    --red-bg: #450a0a;
    --red-fg: #fca5a5;
    --red-bd: #ef4444;
    --amber-bg: #451a03;
    --amber-fg: #fcd34d;
    --amber-bd: #f59e0b;
    --slate-bg: #1e293b;
    --slate-fg: #cbd5e1;
    --slate-bd: #475569;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  header.hero {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding: 20px 24px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 20px;
  }}
  h1 {{ margin: 0 0 4px 0; font-size: 1.5rem; }}
  h2 {{ margin: 0 0 12px 0; font-size: 1.1rem; }}
  h4 {{ margin: 0 0 8px 0; font-size: 0.95rem; color: var(--muted); }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .pill {{
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    border: 1px solid transparent;
  }}
  .pill.green {{ background: var(--green-bg); color: var(--green-fg); border-color: var(--green-bd); }}
  .pill.red {{ background: var(--red-bg); color: var(--red-fg); border-color: var(--red-bd); }}
  .pill.amber {{ background: var(--amber-bg); color: var(--amber-fg); border-color: var(--amber-bd); }}
  .pill.slate {{ background: var(--slate-bg); color: var(--slate-fg); border-color: var(--slate-bd); }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 16px;
    margin-bottom: 20px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
  }}
  .meta-grid {{
    display: grid;
    grid-template-columns: 130px 1fr;
    gap: 6px 12px;
    margin: 0;
    font-size: 0.88rem;
  }}
  .meta-grid.compact {{ grid-template-columns: 90px 1fr; }}
  dt {{ color: var(--muted); }}
  dd {{ margin: 0; word-break: break-word; }}
  code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.86em;
  }}
  .alert {{
    margin-top: 12px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--amber-bd);
    background: var(--amber-bg);
    color: var(--amber-fg);
    font-size: 0.86rem;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
    margin-bottom: 20px;
  }}
  th, td {{
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
    border-right: 1px solid var(--border);
    text-align: left;
    vertical-align: top;
    font-size: 0.9rem;
  }}
  th {{ background: #16223d; color: var(--muted); font-weight: 600; }}
  .matrix-cell.tone-green {{ background: rgba(16, 185, 129, 0.08); }}
  .matrix-cell.tone-red {{ background: rgba(239, 68, 68, 0.14); }}
  .matrix-cell.tone-amber {{ background: rgba(245, 158, 11, 0.12); }}
  .cell-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }}
  .cell-meta {{ font-size: 0.82rem; color: var(--muted); margin-bottom: 8px; }}
  .cell-verdicts {{ font-size: 0.85rem; }}
  details summary {{ cursor: pointer; color: var(--text); }}
  .detail-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
    margin-top: 10px;
  }}
  .obs-block {{
    background: #0c1426;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }}
  .raw-box {{ margin-top: 10px; }}
  .raw-title {{ font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }}
  pre {{
    margin: 0;
    padding: 8px;
    background: #070b16;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow-x: auto;
    font-size: 0.76rem;
    max-height: 240px;
  }}
  footer.digests {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 20px;
    font-size: 0.84rem;
    color: var(--muted);
  }}
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <div>
      <h1>PolicyDiff Security Regression Report</h1>
      <div style="color: var(--muted); font-size: 0.88rem;">
        Schema v{_esc(report['schema_version'])} &middot; Generated {_esc(report['generated_at'])}
      </div>
    </div>
    <div class="badges">
      <span class="pill {outcome_tone}">OUTCOME: {_esc(outcome.upper())}</span>
      {incomplete_badge}
      {demo_banner}
    </div>
  </header>

  <div class="cards">
    {_render_run_card("Baseline Guest", report["baseline"])}
    {_render_run_card("Candidate Guest", report["candidate"])}
  </div>

  <h2>6-Edge IPC Access Matrix</h2>
  <table>
    <thead>
      <tr>
        <th>Client Role</th>
        <th><code>pd_status_t</code> (Status Service)</th>
        <th><code>pd_control_t</code> (Control Service)</th>
      </tr>
    </thead>
    <tbody>
      {"".join(matrix_rows)}
    </tbody>
  </table>

  <h2>Detailed Edge Observations</h2>
  <table>
    <thead>
      <tr>
        <th>Edge</th>
        <th>Expected</th>
        <th>Baseline</th>
        <th>Candidate</th>
        <th>Expectation Result</th>
        <th>Baseline Change</th>
        <th>Evidence &amp; Raw Diagnostics</th>
      </tr>
    </thead>
    <tbody>
      {"".join(detail_rows)}
    </tbody>
  </table>

  <footer class="digests">
    <div><strong>Fixture SHA-256:</strong> <code>{_esc(report['fixture_sha256'])}</code></div>
    <div><strong>Expectations SHA-256:</strong> <code>{_esc(report['expectations_sha256'])}</code></div>
  </footer>
</div>
</body>
</html>
"""
