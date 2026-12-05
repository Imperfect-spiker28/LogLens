"""Log ingestion and normalization for Nginx/Apache, JSONL, and plain text logs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

_ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
)


@dataclass
class LogEvent:
    source_file: str
    line_no: int
    ip: str
    timestamp: str
    method: str
    path: str
    status: Optional[int]
    raw: str


def parse_line(source_file: str, line_no: int, line: str) -> Optional[LogEvent]:
    text = line.strip()
    if not text:
        return None

    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                status_val = obj.get("status")
                return LogEvent(
                    source_file=source_file,
                    line_no=line_no,
                    ip=str(obj.get("ip") or obj.get("remote_addr") or "-"),
                    timestamp=str(obj.get("timestamp") or obj.get("time") or ""),
                    method=str(obj.get("method") or "LOG").upper(),
                    path=str(obj.get("path") or obj.get("url") or obj.get("message") or ""),
                    status=int(status_val) if status_val is not None else None,
                    raw=text,
                )
        except json.JSONDecodeError:
            pass

    m = _ACCESS_LOG_RE.match(text)
    if m:
        return LogEvent(
            source_file=source_file,
            line_no=line_no,
            ip=m.group("ip"),
            timestamp=m.group("ts"),
            method=m.group("method"),
            path=m.group("path"),
            status=int(m.group("status")),
            raw=text,
        )

    return LogEvent(
        source_file=source_file,
        line_no=line_no,
        ip="-",
        timestamp="",
        method="LOG",
        path=text,
        status=None,
        raw=text,
    )


def load_events(paths: Sequence[str | Path]) -> List[LogEvent]:
    events: List[LogEvent] = []
    for raw_path in paths:
        p = Path(raw_path)
        if not p.exists():
            raise FileNotFoundError(f"Log path not found: {p}")
        files = [p] if p.is_file() else sorted(f for f in p.rglob("*") if f.is_file())
        for f in files:
            for idx, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                ev = parse_line(str(f), idx, line)
                if ev:
                    events.append(ev)
    return events
