"""Security and operational anomaly detection rules for parsed logs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from .parser import LogEvent

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

_ATTACK_PATTERNS = [
    ("SQL injection probe", re.compile(r"(?i)(\bunion\b\s+\bselect\b|\bor\b\s+1=1|--\s*$|%27%20or)")),
    ("Path traversal probe", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f)", re.IGNORECASE)),
    ("XSS probe", re.compile(r"(?i)(<script|javascript:|onerror=|%3cscript)")),
]

_SENSITIVE_PATHS = ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin", "/admin/login")


@dataclass
class Alert:
    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW
    ip: str
    location: str
    message: str


@dataclass
class AnalysisSummary:
    total_events: int
    status_counts: Dict[str, int] = field(default_factory=dict)
    top_ips: Dict[str, int] = field(default_factory=dict)
    alerts: List[Alert] = field(default_factory=list)

    def count_by_severity(self) -> Dict[str, int]:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in self.alerts:
            counts[a.severity] = counts.get(a.severity, 0) + 1
        return counts

    def should_fail(self, fail_on: str) -> bool:
        threshold = _SEVERITY_RANK[fail_on.upper()]
        return any(_SEVERITY_RANK.get(a.severity, 0) >= threshold for a in self.alerts)


def analyze_events(events: List[LogEvent], brute_force_threshold: int = 5) -> AnalysisSummary:
    status_counts: Dict[str, int] = {}
    ip_counts: Dict[str, int] = {}
    auth_failures_by_ip: Dict[str, List[LogEvent]] = {}
    server_errors = 0
    alerts: List[Alert] = []

    for ev in events:
        if ev.ip != "-":
            ip_counts[ev.ip] = ip_counts.get(ev.ip, 0) + 1
        if ev.status is not None:
            bucket = f"{ev.status // 100}xx"
            status_counts[bucket] = status_counts.get(bucket, 0) + 1
            if ev.status in (401, 403) and ev.ip != "-":
                auth_failures_by_ip.setdefault(ev.ip, []).append(ev)
            if ev.status >= 500:
                server_errors += 1

        target = f"{ev.path} {ev.raw}"
        for label, regex in _ATTACK_PATTERNS:
            if regex.search(target):
                alerts.append(
                    Alert(
                        rule_id="LL002",
                        severity="HIGH",
                        ip=ev.ip,
                        location=f"{ev.source_file}:{ev.line_no}",
                        message=f"{label} detected in request '{ev.path}'.",
                    )
                )
                break

        lower_path = ev.path.lower()
        for sensitive in _SENSITIVE_PATHS:
            if sensitive in lower_path:
                alerts.append(
                    Alert(
                        rule_id="LL004",
                        severity="LOW",
                        ip=ev.ip,
                        location=f"{ev.source_file}:{ev.line_no}",
                        message=f"Sensitive endpoint scan for '{sensitive}'.",
                    )
                )
                break

    for ip, fails in auth_failures_by_ip.items():
        if len(fails) >= brute_force_threshold:
            first = fails[0]
            alerts.append(
                Alert(
                    rule_id="LL001",
                    severity="HIGH",
                    ip=ip,
                    location=f"{first.source_file}:{first.line_no}",
                    message=f"Auth brute-force burst: {len(fails)} 401/403 responses from {ip}.",
                )
            )

    if server_errors >= 3:
        alerts.append(
            Alert(
                rule_id="LL003",
                severity="MEDIUM",
                ip="-",
                location="aggregate",
                message=f"Elevated 5xx error count ({server_errors} responses).",
            )
        )

    top_ips = dict(sorted(ip_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10])
    return AnalysisSummary(
        total_events=len(events),
        status_counts=status_counts,
        top_ips=top_ips,
        alerts=alerts,
    )
