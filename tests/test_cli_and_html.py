"""Tests for HTML matrix report generation and --from-json CLI mode."""

from __future__ import annotations

import json
from pathlib import Path

from policydiff.cli import run_cli
from policydiff.html_report import render_html_report
from policydiff.models import EXIT_INCOMPLETE, EXIT_PASS, EXIT_REGRESSION

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_from_json_renders_all_example_reports(tmp_path: Path) -> None:
    cases = (
        ("clean.json", EXIT_PASS, "OUTCOME: PASS", "SYNTHETIC DEMO"),
        ("regression.json", EXIT_REGRESSION, "OUTCOME: REGRESSION", "unintended_grant"),
        ("incomplete.json", EXIT_INCOMPLETE, "OUTCOME: INCOMPLETE", "INCOMPLETE EVIDENCE"),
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
        assert marker1 in rendered
        assert marker2 in rendered
        assert "operator.status" in rendered
        assert "guest.control" in rendered


def test_html_renderer_escapes_untrusted_strings() -> None:
    report = json.loads((REPO_ROOT / "examples" / "regression.json").read_text(encoding="utf-8"))
    report["candidate"]["image_label"] = '<script>alert("xss")</script>'
    rendered = render_html_report(report)
    assert "<script>" not in rendered
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in rendered
