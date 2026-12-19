#!/usr/bin/env bash
set -u

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV_PY="${AGENT_VENV_PYTHON:-$HOME/.venvs/hssasbi-agent/bin/python}"
ENV_FILE="${AGENT_ENV_FILE:-$HOME/.config/hssasbi/agent.env}"

cd "$REPO_ROOT" || exit 1

while true; do
  echo "[$(date -u +%FT%TZ)] Starting agent supervisor..."
  "$VENV_PY" -m agent.src.main --env-file "$ENV_FILE"
  EXIT_CODE=$?
  echo "[$(date -u +%FT%TZ)] Agent exited with code ${EXIT_CODE}. Restarting in 5s..."
  sleep 5
done
