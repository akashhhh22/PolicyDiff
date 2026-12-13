"""Tests for HTML matrix report generation and --from-json CLI mode."""

from __future__ import annotations

import json
from pathlib import Path

from policydiff.cli import run_cli
from policydiff.diff import validate_report
from policydiff.html_report import render_html_report
from policydiff.models import EXIT_INCOMPLETE, EXIT_PASS, EXIT_REGRESSION

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_from_json_renders_all_example_reports(tmp_path: Path) -> None:
    cases = (
        ("clean.json", EXIT_PASS, "Pass", "0 regressions · 6 unchanged · Evidence complete"),
        ("regression.json", EXIT_REGRESSION, "Regression", "2 regressions · 4 unchanged · Evidence complete"),
        ("incomplete.json", EXIT_INCOMPLETE, "Incomplete", "Evidence incomplete (3 of 6 checks)"),
    )
    for filename, expected_rc, marker1, marker2 in cases:
        html_out = tmp_path / f"{filename}.html"
        rc = run_cli(
            [
                "--from-json",
                str(REPO_ROOT / "examples" / filename),
                "--html",
                str(html_out),
            ]
        )
        assert rc == expected_rc
        rendered = html_out.read_text(encoding="utf-8")
        assert f'<title>PolicyDiff · {marker1}</title>' in rendered
        assert marker2 in rendered
        assert "Synthetic demo" in rendered
        assert "operator.status" in rendered
        assert "guest.control" in rendered
        assert rendered.count('class="priority-') == 6


def test_html_renderer_escapes_untrusted_strings() -> None:
    report = json.loads((REPO_ROOT / "examples" / "regression.json").read_text(encoding="utf-8"))
    report["candidate"]["image_label"] = '<script>alert("xss")</script>'
    rendered = render_html_report(
        report, raw_evidence={"candidate": {"guest.control": {"trace": "<script>raw</script>"}}}
    )
    assert "<script>" not in rendered
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in rendered
    assert "&lt;script&gt;raw&lt;/script&gt;" in rendered


def test_regressions_lead_with_incomplete_baseline_evidence() -> None:
    report = json.loads((REPO_ROOT / "examples" / "regression.json").read_text(encoding="utf-8"))
    incomplete = json.loads((REPO_ROOT / "examples" / "incomplete.json").read_text(encoding="utf-8"))
    edge = next(edge for edge in report["edges"] if edge["edge_id"] == "guest.control")
    edge["baseline"] = incomplete["edges"][0]["candidate"]
    edge["comparison"]["baseline_change"] = "unknown"
    report["summary"]["has_incomplete_evidence"] = True
    validate_report(report)

    rendered = render_html_report(report)
    assert "<title>PolicyDiff · Regression</title>" in rendered
    assert "Evidence incomplete (1 of 6 checks)" in rendered
    assert "Change from baseline unknown" in rendered
    assert rendered.index("Lost required connection") < rendered.index("Matches expectation")
    assert rendered.index("Unintended grant") < rendered.index("Matches expectation")
