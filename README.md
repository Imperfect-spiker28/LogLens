# LogLens

Zero-dependency log ingestion, security anomaly detection engine, and standalone HTML incident dashboard.

## Features

- **Multi-format log parsing** — Supports Nginx/Apache access logs, JSON-lines (`jsonl`), and plain application error logs.
- **Security & anomaly rules**:
  - `LL001` (`HIGH`) — Auth brute-force / 401/403 burst per source IP.
  - `LL002` (`HIGH`) — SQL injection, XSS, and path-traversal probe signatures.
  - `LL003` (`MEDIUM`) — Elevated HTTP 5xx error bursts.
  - `LL004` (`LOW`) — Sensitive path scanning (`/.env`, `/.git/config`, `/wp-login.php`).
- **Reporting & CI gates** — Outputs `--json`, standalone `--html` incident dashboards, and configurable `--fail-on high|medium|low` exit codes.

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Analyze access logs and emit JSON
loglens analyze examples/access.log --json

# Generate an HTML incident dashboard and fail on HIGH findings
loglens analyze examples/access.log --html report.html --fail-on high
```

## CI Integration

A ready-to-use GitHub Actions workflow is included in [`docs/ci.yml`](docs/ci.yml).
