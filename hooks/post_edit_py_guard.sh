#!/usr/bin/env bash
set -euo pipefail

PAYLOAD="$(cat)"
FILE_PATH="$(python3 -c 'import json, sys; d=json.loads(sys.argv[1]); print(d.get("tool_input", {}).get("file_path", "") or d.get("file_path", ""))' "$PAYLOAD" 2>/dev/null || true)"

if [[ -z "$FILE_PATH" || "$FILE_PATH" != *.py || ! -f "$FILE_PATH" ]]; then
    exit 0
fi

case "$FILE_PATH" in
    *.env* | *.pem | *.key | *.crt | *.tfstate* | */storage/private/* | */storage/sensitive/*)
        exit 0
        ;;
esac

PYTHON_BIN="python3"
if [[ -x "./.venv/bin/python" ]]; then
    PYTHON_BIN="./.venv/bin/python"
fi

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1 && [[ ! -x "$PYTHON_BIN" ]]; then
    echo "post_edit_py_guard: python interpreter not found; skipping syntax check." >&2
    exit 0
fi

"$PYTHON_BIN" -m py_compile "$FILE_PATH"

# Run Ruff only when available; missing optional tools must not fail the hook.
RUFF_BIN=""
if [[ -x "./.venv/bin/ruff" ]]; then
    RUFF_BIN="./.venv/bin/ruff"
elif command -v ruff >/dev/null 2>&1; then
    RUFF_BIN="$(command -v ruff)"
fi
if [[ -n "$RUFF_BIN" ]]; then
    "$RUFF_BIN" check "$FILE_PATH"
fi

# Non-blocking schema drift reminder when database models or migrations are modified
if [[ "$FILE_PATH" == *models.py || "$FILE_PATH" == */alembic/versions/*.py ]]; then
    if [[ -x "./.venv/bin/alembic" ]]; then
        if ! ./.venv/bin/alembic check >/dev/null 2>&1; then
            echo "ALEMBIC NOTICE: Model/migration drift detected. Remember explicit server_default on new non-nullable columns and run ./.venv/bin/alembic revision --autogenerate && ./.venv/bin/alembic upgrade head." >&2
        fi
    fi
fi
