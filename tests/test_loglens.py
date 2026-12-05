"""Tests for LogLens."""

from __future__ import annotations

import json
from pathlib import Path

from loglens.cli import main
from loglens.detector import analyze_events
from loglens.parser import load_events


def test_detects_bruteforce_sqli_and_sensitive_paths(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    lines = [
        '10.0.0.5 - - [05/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 12',
        '10.0.0.9 - - [05/Dec/2026:10:00:02 +0000] "GET /search?q=../../etc/passwd HTTP/1.1" 400 10',
    ] + [
        f'10.0.0.8 - - [05/Dec/2026:10:00:0{i} +0000] "POST /auth HTTP/1.1" 401 10' for i in range(3, 8)
    ]
    log_file.write_text("\n".join(lines), encoding="utf-8")

    events = load_events([log_file])
    summary = analyze_events(events, brute_force_threshold=5)
    rule_ids = {a.rule_id for a in summary.alerts}
    assert {"LL001", "LL002", "LL004"}.issubset(rule_ids)


def test_jsonl_parsing_html_report_and_fail_gate(tmp_path: Path, capsys) -> None:
    jsonl = tmp_path / "events.jsonl"
    jsonl.write_text(
        "\n".join(
            [
                json.dumps({"ip": "1.2.3.4", "method": "GET", "path": "/api/ok", "status": 200}),
                json.dumps({"ip": "5.6.7.8", "method": "GET", "path": "/api?q=<script>alert(1)</script>", "status": 400}),
            ]
        ),
        encoding="utf-8",
    )
    out_html = tmp_path / "incident.html"
    rc = main(["analyze", str(jsonl), "--html", str(out_html), "--fail-on", "high", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["counts"]["HIGH"] == 1
    assert out_html.exists()
    assert "LogLens Security" in out_html.read_text(encoding="utf-8")
