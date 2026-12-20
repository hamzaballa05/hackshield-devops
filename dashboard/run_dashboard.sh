#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${DASHBOARD_PORT:-8088}"

# Strictly loopback-only read-only dashboard: never load any secret file or bind 0.0.0.0.
if [ -n "${DASHBOARD_VENV_PYTHON:-}" ] && [ -x "${DASHBOARD_VENV_PYTHON}" ]; then
  PY_BIN="${DASHBOARD_VENV_PYTHON}"
elif [ -x "$HOME/.venvs/hssasbi-dashboard/bin/python" ]; then
  PY_BIN="$HOME/.venvs/hssasbi-dashboard/bin/python"
elif [ -x "$HOME/.venvs/hssasbi-agent/bin/python" ]; then
  PY_BIN="$HOME/.venvs/hssasbi-agent/bin/python"
else
  PY_BIN="python3"
fi

cd "$REPO_ROOT"
echo "[$(date -u +%FT%TZ)] Starting Mission Control read-only dashboard on http://127.0.0.1:${PORT}"
exec "$PY_BIN" -m uvicorn dashboard.app:app --host 127.0.0.1 --port "$PORT"
