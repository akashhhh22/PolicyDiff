"""Self-contained HTML report renderer for PolicyDiff v1.0.0 reports."""

from __future__ import annotations

import html
import json
from typing import Any

_FINDINGS = {
    "unintended_grant": "Unintended grant",
    "lost_required_connection": "Lost required connection",
    "incomplete": "Candidate inconclusive",
    "match": "Matches expectation",
}
_REGRESSIONS = {"unintended_grant", "lost_required_connection"}
_OUTCOMES = {"pass": "Pass", "regression": "Regression", "incomplete": "Incomplete"}


def _esc(value: object) -> str:
    return html.escape("—" if value is None else str(value), quote=True)


def _fields(fields: dict[str, object]) -> str:
    return '<dl>' + "".join(
        f"<dt>{_esc(label)}</dt><dd><code>{_esc(value)}</code></dd>"
        for label, value in fields.items()
    ) + "</dl>"


def _render_run(title: str, run: dict[str, Any]) -> str:
    policy_id = run["policy_id"]
    fields = _fields({
        "Image": run["image_label"],
        "Boot ID": run["boot_id"],
        "QNX version": run["qnx_version"],
        "Policy ID": f"{policy_id} (0x{policy_id:08x})" if policy_id is not None else None,
    })
    issue_html = ""
    if issue := run.get("preflight_issue"):
        error = issue["error"]
        issue_html = (
            f'<p class="warning">Preflight: {_esc(issue["reason"])} '
            f'<code>{_esc(error["code"])}</code> · {_esc(error["detail"])}</p>'
        )
    return f"<section><h3>{title}</h3>{fields}{issue_html}</section>"


def _render_observation(title: str, obs: dict[str, Any], raw: dict[str, Any] | None) -> str:
    fields = _fields({
        "Verdict": obs["verdict"],
        "Phase": obs["phase"],
        "Reason": obs["reason"],
        "Instance": obs["service_instance_id"],
        "Error": f'{obs["error"]["code"]}: {obs["error"]["detail"]}' if obs["error"] else None,
    })
    raw_html = ""
    if raw:
        raw_html = (
            '<details><summary>Raw probe and pidin trace</summary>'
            f'<pre tabindex="0">{_esc(json.dumps(raw, indent=2))}</pre></details>'
        )
    return f"<section><h3>{title}</h3>{fields}{raw_html}</section>"


def _edge_priority(edge: dict[str, Any]) -> int:
    comparison = edge["comparison"]
    if comparison["expectation_result"] in _REGRESSIONS:
        return 0
    if comparison["baseline_change"] == "unknown":
        return 1
    return 2


def _render_edge(edge: dict[str, Any]) -> str:
    comparison = edge["comparison"]
    finding = _FINDINGS[comparison["expectation_result"]]
    change = comparison["baseline_change"]
    change_label = {
        "changed": "Changed from baseline",
        "unchanged": "Unchanged",
        "unknown": "Change from baseline unknown",
    }[change]
    values = {
        "Expected": edge["expected_access"],
        "Baseline": edge["baseline"]["verdict"],
        "Candidate": edge["candidate"]["verdict"],
    }
    cells = "".join(
        f'<td role="cell"><span class="mobile-label" aria-hidden="true">{label}</span>'
        f'<span class="{_esc(value)}">{_esc(value.capitalize())}</span></td>'
        for label, value in values.items()
    )
    return (
        f'<tr role="row" class="priority-{_edge_priority(edge)}">'
        f'<th scope="row" role="rowheader"><code>{_esc(edge["edge_id"])}</code></th>'
        f'{cells}<td role="cell" class="finding"><strong>{_esc(finding)}</strong>'
        f'<small>{_esc(change_label)}</small></td></tr>'
    )


def render_html_report(
    report: dict[str, Any],
    *,
    raw_evidence: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Render a standalone report with confirmed violations before other checks."""
    summary = report["summary"]
    outcome = summary["outcome"]
    source = "Synthetic demo" if report["data_kind"] == "synthetic_demo" else "QNX guest run"
    edges = sorted(report["edges"], key=_edge_priority)
    regressions = sum(_edge_priority(edge) == 0 for edge in edges)
    unchanged = sum(edge["comparison"]["baseline_change"] == "unchanged" for edge in edges)
    other_changes = sum(
        edge["comparison"]["baseline_change"] == "changed" and _edge_priority(edge) != 0
        for edge in edges
    )
    unknown = sum(edge["comparison"]["baseline_change"] == "unknown" for edge in edges)

    regression_label = "regression" if regressions == 1 else "regressions"
    counts = f"{regressions} {regression_label} · {unchanged} unchanged"
    if other_changes:
        counts += f" · {other_changes} other {'change' if other_changes == 1 else 'changes'}"
    evidence = "Evidence complete"
    if summary["has_incomplete_evidence"]:
        evidence = f'<span class="warning">Evidence incomplete ({unknown} of {len(edges)} checks)</span>'

    details = []
    for edge in edges:
        edge_id = edge["edge_id"]
        observations = "".join(
            _render_observation(side.capitalize(), edge[side], (raw_evidence or {}).get(side, {}).get(edge_id))
            for side in ("baseline", "candidate")
        )
        details.append(
            f'<details><summary><code>{_esc(edge_id)}</code></summary>'
            f'<div class="columns">{observations}</div></details>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PolicyDiff · {_esc(_OUTCOMES[outcome])}</title>
<style>
  :root {{
    color-scheme: light;
    --paper: #fff;
    --ground: #f4f6f8;
    --ink: #182435;
    --muted: #49596a;
    --rule: #d7dfe6;
    --red: #922b2d;
    --amber: #805000;
    --green: #245d49;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--ground);
    color: var(--ink);
    font: 1rem/1.5 "Segoe UI", system-ui, sans-serif;
  }}
  main {{ width: min(70rem, 100% - 3rem); margin: 0 auto; padding: 2.5rem 0 3rem; }}
  header {{ padding-bottom: 1.35rem; border-bottom: 1px solid var(--rule); }}
  h1, h2, h3, p {{ margin: 0; }}
  h1 {{ font: 700 clamp(2.125rem, 5vw, 3.25rem)/1.08 Georgia, serif; letter-spacing: -.035em; }}
  h2 {{ font-size: 1.15rem; letter-spacing: -.015em; margin: 1.5rem 0 .65rem; }}
  h3 {{ font-size: .9375rem; margin-bottom: .5rem; }}
  .source {{ color: var(--muted); font-size: .875rem; margin-top: .4rem; }}
  .outcome {{ font-weight: 700; }}
  .outcome.regression, .priority-0 .finding strong {{ color: var(--red); }}
  .outcome.pass {{ color: var(--green); }}
  .outcome.incomplete, .warning, .inconclusive {{ color: var(--amber); font-weight: 650; }}
  .run-summary {{ margin-top: 1.1rem; font-size: 1.125rem; font-weight: 650; text-wrap: balance; }}
  .table-frame {{ background: var(--paper); border: 1px solid var(--rule); border-radius: 12px; }}
  table {{ width: 100%; border-collapse: collapse; border-spacing: 0; }}
  th, td {{ text-align: left; vertical-align: top; padding: .72rem .9rem; }}
  thead {{ color: var(--muted); font-size: .8rem; }}
  tbody tr {{ border-top: 1px solid var(--rule); font-size: .92rem; }}
  tbody th {{ width: 25%; }}
  tbody td {{ width: 13%; }}
  tbody .finding {{ width: 36%; }}
  .priority-0 {{ background: #fdf1ef; }}
  .priority-1 {{ background: #fff8e9; }}
  .finding small {{ display: block; color: var(--muted); font-size: .8rem; margin-top: .1rem; }}
  .mobile-label {{ display: none; }}
  code, pre {{ font-family: ui-monospace, Consolas, monospace; }}
  code {{ font-size: .9em; overflow-wrap: anywhere; }}
  .disclosures {{ margin-top: 1.25rem; border-top: 1px solid var(--rule); }}
  .disclosures > details {{ border-bottom: 1px solid var(--rule); }}
  summary {{ cursor: pointer; padding: .7rem .25rem; font-weight: 650; }}
  summary:hover {{ color: #234c74; }}
  :focus-visible {{ outline: 2px solid #245b90; outline-offset: 2px; }}
  .columns {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1.5rem; padding: .3rem .25rem 1rem; }}
  .observations {{ padding: 0 .25rem .35rem 1rem; }}
  .observations > details + details {{ border-top: 1px solid var(--rule); }}
  dl {{ display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .25rem .8rem; margin: 0; font-size: .875rem; }}
  dt {{ color: var(--muted); }}
  dd {{ margin: 0; overflow-wrap: anywhere; }}
  .digests {{ padding: 0 .25rem 1rem; }}
  .warning {{ margin-top: .5rem; font-size: .875rem; overflow-wrap: anywhere; }}
  pre {{ background: var(--paper); border: 1px solid var(--rule); padding: .75rem; margin: 0; overflow: auto; max-height: 16rem; font-size: .8rem; }}
  @media (max-width: 44rem) {{
    main {{ width: calc(100% - 2rem); padding: 1.25rem 0 2rem; }}
    thead {{ position: absolute; width: 1px; height: 1px; clip-path: inset(50%); overflow: hidden; }}
    table, tbody {{ display: block; }}
    tbody tr {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); padding: .7rem .75rem; gap: .35rem .5rem; }}
    tbody tr:first-child {{ border-top: 0; border-radius: 11px 11px 0 0; }}
    tbody tr:last-child {{ border-radius: 0 0 11px 11px; }}
    tbody th, tbody td, tbody .finding {{ width: auto; padding: 0; overflow-wrap: anywhere; }}
    tbody th, tbody .finding {{ grid-column: 1 / -1; }}
    .mobile-label {{ display: block; color: var(--muted); font-size: .75rem; }}
    .finding small {{ display: inline; margin-left: .4rem; }}
    .columns {{ grid-template-columns: minmax(0, 1fr); }}
    .digests dl {{ grid-template-columns: minmax(0, 1fr); }}
  }}
</style>
</head>
<body>
<main>
  <header>
    <h1>PolicyDiff</h1>
    <p class="source">{source} · <span class="outcome {_esc(outcome)}">{_esc(_OUTCOMES[outcome])}</span></p>
    <p class="run-summary">{counts} · {evidence}</p>
  </header>

  <section aria-labelledby="access-checks">
    <h2 id="access-checks">Access checks</h2>
    <div class="table-frame">
      <table role="table" aria-labelledby="access-checks">
        <thead role="rowgroup">
          <tr role="row">
            <th scope="col" role="columnheader">Client · service</th>
            <th scope="col" role="columnheader">Expected</th>
            <th scope="col" role="columnheader">Baseline</th>
            <th scope="col" role="columnheader">Candidate</th>
            <th scope="col" role="columnheader">Finding</th>
          </tr>
        </thead>
        <tbody role="rowgroup">{"".join(_render_edge(edge) for edge in edges)}</tbody>
      </table>
    </div>
  </section>

  <div class="disclosures">
    <details>
      <summary>Guest provenance</summary>
      <div class="columns">{_render_run("Baseline", report["baseline"])}{_render_run("Candidate", report["candidate"])}</div>
      <div class="digests">{_fields({
          "Generated": report["generated_at"],
          "Schema": report["schema_version"],
          "Fixture SHA-256": report["fixture_sha256"],
          "Expectations SHA-256": report["expectations_sha256"],
      })}</div>
    </details>
    <details>
      <summary>Observation details</summary>
      <div class="observations">{"".join(details)}</div>
    </details>
  </div>
</main>
</body>
</html>
"""
