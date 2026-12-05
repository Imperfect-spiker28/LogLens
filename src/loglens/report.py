"""Standalone HTML incident dashboard renderer."""

from __future__ import annotations

import html
from datetime import datetime, timezone

from .detector import AnalysisSummary


def render_html_report(summary: AnalysisSummary, title: str = "LogLens Security & Incident Report") -> str:
    counts = summary.count_by_severity()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    rows = "".join(
        f"<tr><td><span class='sev {html.escape(a.severity.lower())}'>{html.escape(a.severity)}</span></td>"
        f"<td><code>{html.escape(a.rule_id)}</code></td>"
        f"<td><code>{html.escape(a.ip)}</code></td>"
        f"<td><code>{html.escape(a.location)}</code></td>"
        f"<td>{html.escape(a.message)}</td></tr>"
        for a in summary.alerts
    ) or "<tr><td colspan='5'>No security or anomaly alerts detected.</td></tr>"

    ip_pills = "".join(
        f"<span class='pill'>{html.escape(ip)}: {cnt}</span>"
        for ip, cnt in summary.top_ips.items()
    ) or "<span class='muted'>No IP traffic</span>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{html.escape(title)}</title>
  <style>
    :root {{
      --bg: #0b0f14;
      --surface: #121821;
      --elevated: #1a2230;
      --text: #e6edf3;
      --muted: #8b949e;
      --border: #263142;
      --high: #ef4444;
      --medium: #f59e0b;
      --low: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 2rem 1rem;
    }}
    main {{ max-width: 980px; margin: 0 auto; }}
    h1 {{ margin: 0 0 0.25rem; font-size: 1.65rem; }}
    .ts {{ color: var(--muted); font-size: 0.85rem; margin-bottom: 1.5rem; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 0.75rem;
      margin-bottom: 1.5rem;
    }}
    .stat {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.9rem 1rem;
    }}
    .stat .label {{ color: var(--muted); font-size: 0.75rem; text-transform: uppercase; }}
    .stat .val {{ font-size: 1.4rem; font-weight: 700; margin-top: 0.2rem; }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem;
      margin-bottom: 1.5rem;
    }}
    .pill {{
      display: inline-block;
      background: var(--elevated);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 0.2rem 0.65rem;
      font-size: 0.8rem;
      margin: 0.2rem 0.25rem 0.2rem 0;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ padding: 0.55rem 0.5rem; border-bottom: 1px solid var(--border); text-align: left; }}
    .sev {{ font-weight: 700; font-size: 0.75rem; padding: 0.15rem 0.45rem; border-radius: 4px; background: var(--elevated); }}
    .sev.high {{ color: var(--high); }}
    .sev.medium {{ color: var(--medium); }}
    .sev.low {{ color: var(--low); }}
  </style>
</head>
<body>
  <main>
    <h1>{html.escape(title)}</h1>
    <div class="ts">Generated {html.escape(ts)}</div>
    <section class="grid">
      <div class="stat"><div class="label">Events</div><div class="val">{summary.total_events}</div></div>
      <div class="stat"><div class="label">High Alerts</div><div class="val">{counts['HIGH']}</div></div>
      <div class="stat"><div class="label">Medium Alerts</div><div class="val">{counts['MEDIUM']}</div></div>
      <div class="stat"><div class="label">Low Alerts</div><div class="val">{counts['LOW']}</div></div>
    </section>
    <section class="panel">
      <h3>Top Source IPs</h3>
      <div>{ip_pills}</div>
    </section>
    <section class="panel">
      <h3>Detected Alerts</h3>
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>IP</th><th>Location</th><th>Message</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>
"""
