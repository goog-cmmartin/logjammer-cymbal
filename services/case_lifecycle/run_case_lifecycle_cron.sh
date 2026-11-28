#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${CYMBAL_SOAR_PYTHON:-$HOME/.venvs/secops_sdk/bin/python3}"
LOG="${CYMBAL_LIFECYCLE_LOG:-/tmp/cymbal_case_lifecycle.log}"
LOCK="${CYMBAL_LIFECYCLE_LOCK:-/tmp/cymbal_case_lifecycle.lock}"

exec 9>"$LOCK"
if ! flock -n 9; then
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] SKIP: previous run still active" >> "$LOG"
  exit 0
fi

{
  echo "============================================================"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] START case_lifecycle_cron.py --apply"
  cd "$REPO_ROOT"
  if [[ -f "$REPO_ROOT/config/env" ]]; then
    # shellcheck disable=SC1091
    source "$REPO_ROOT/config/env"
  fi
  export PYTHONPATH="${PYTHONPATH:-}:$REPO_ROOT/soar"
  "$PYTHON" "$REPO_ROOT/services/case_lifecycle/case_lifecycle_cron.py" --apply
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] DONE"
} >> "$LOG" 2>&1
