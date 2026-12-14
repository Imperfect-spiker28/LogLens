# LogLens Architecture

## Source Modules

- `src/loglens/__init__.py`
- `src/loglens/cli.py`
- `src/loglens/detector.py`
- `src/loglens/parser.py`
- `src/loglens/report.py`

## Design Principles
- Zero external runtime dependencies (Python standard library only where applicable).
- Deterministic exit codes (`0` pass, non-zero fail) for CI/CD integration.
- Machine-readable JSON output alongside human-readable terminal summaries.
