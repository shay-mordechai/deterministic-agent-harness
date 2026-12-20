#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

START_TIME=$(date +%s)
echo "=== Running Deterministic Agent Harness Verification ==="

trap 'echo "============================================================"; echo "HARNESS FAIL"; echo "============================================================"' ERR

shopt -s nullglob

echo "[1/4] Checking shell script syntax..."
shell_files=(scripts/*.sh hooks/*.sh)
if ((${#shell_files[@]} > 0)); then
  for shell_file in "${shell_files[@]}"; do
    bash -n "${shell_file}"
  done
  echo "  Validated ${#shell_files[@]} shell script(s)."
else
  echo "  No shell scripts found; skipping."
fi

echo "[2/4] Checking Python syntax..."
python_files=(scripts/*.py hooks/*.py)
if ((${#python_files[@]} > 0)); then
  python3 -m py_compile "${python_files[@]}"
  echo "  Validated ${#python_files[@]} Python file(s)."
else
  echo "  No Python files found; skipping."
fi

echo "[3/4] Running static checks on present Python directories..."
if command -v ruff >/dev/null 2>&1 && compgen -G "scripts/*.py" >/dev/null; then
  ruff format --check scripts
  ruff check scripts
else
  echo "  ruff not installed or no script files present; skipping lint/format checks."
fi

echo "[4/4] Running primary audit against sample session..."
SAMPLE_PATH="examples/sample_session.jsonl"
if [[ ! -f "${SAMPLE_PATH}" ]]; then
  echo "Error: Missing required sample session file: ${SAMPLE_PATH}" >&2
  exit 1
fi
python3 scripts/audit_cli_telemetry.py "${SAMPLE_PATH}"

END_TIME=$(date +%s)
DURATION=$((END_TIME - START_TIME))

echo "============================================================"
echo "HARNESS PASS (Duration: ${DURATION}s)"
echo "============================================================"
