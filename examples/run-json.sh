#!/usr/bin/env bash
set -euo pipefail
echo 'Running LogLens checks'
pytest -q
