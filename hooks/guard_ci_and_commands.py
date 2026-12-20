#!/usr/bin/env python3
"""PreToolUse hook blocking CI/CD tampering, hook bypasses, destructive commands, and broken sandbox loops."""

import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

# Human-only override for intentional CI/infrastructure updates.
if os.environ.get("ALLOW_INFRA_EDIT") == "1":
    sys.exit(0)

REPO_ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = Path(os.environ.get("HARNESS_STATE_DIR", ".harness"))
if not STATE_DIR.is_absolute():
    STATE_DIR = REPO_ROOT / STATE_DIR
STATE_PATH = STATE_DIR / "logs" / "loop_state.json"
STALE_WINDOW_SECONDS = 600

LOCKED_INFRA_PATHS = (
    r"(^|/)\.github/workflows(/|$)",
    r"(^|/)\.pre-commit-config\.yaml$",
    r"(^|/)infra(?:structure)?/src(/|$)",
    r"(^|/)deploy[^/]*\.ya?ml$",
)
LOCKED_INFRA_RE = re.compile("|".join(LOCKED_INFRA_PATHS))

DANGEROUS_BASH_PATTERNS = (
    (r"--no-verify\b", "Bypassing git pre-commit hooks with --no-verify is forbidden."),
    (r"\bgit\s+push\s+.*(--force|-f)\b", "Force-pushing git history is forbidden."),
    (r"\balembic\s+downgrade\b", "Running alembic downgrade is forbidden for agents."),
    (r"\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b", "Destructive SQL DDL is forbidden."),
    (
        r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?)\b",
        "Piping remote scripts to a shell is forbidden.",
    ),
)


def block(reason: str) -> None:
    sys.stderr.write(f"SECURITY GUARD VIOLATION: {reason}\n")
    sys.exit(2)


def is_sandbox_circuit_open() -> bool:
    if os.environ.get("ALLOW_LOOP_RETRY") == "1" or not STATE_PATH.is_file():
        return False
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        now = dt.datetime.now(dt.UTC).timestamp()
        if now - float(data.get("updated_at", 0.0)) > STALE_WINDOW_SECONDS:
            return False
        return bool(data.get("sandbox_blocked"))
    except (OSError, ValueError, TypeError):
        return False


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        sys.exit(0)

    tool_name = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input", {}) or {}

    if tool_name in {"Edit", "Write", "MultiEdit", "edit_files", "editFiles", "apply_patch"}:
        file_path = str(tool_input.get("file_path", "")).replace("\\", "/")
        if LOCKED_INFRA_RE.search(file_path):
            block(
                f"Modifying '{file_path}' is blocked. CI workflows, infrastructure configs, "
                "and security filters require explicit human approval (ALLOW_INFRA_EDIT=1)."
            )

        if "alembic/versions/" in file_path and tool_name == "Edit":
            block(
                f"Editing existing migration '{file_path}' is forbidden. "
                "Create a new forward Alembic revision instead."
            )

    if tool_name in {"Bash", "run_in_terminal", "execute_command"}:
        if is_sandbox_circuit_open():
            block(
                "SANDBOX CIRCUIT BREAKER ACTIVE: Shell execution is blocked in this sandboxed session. "
                "Do NOT retry commands. Provide a single host terminal command block to the user and stop."
            )
        command = str(tool_input.get("command") or tool_input.get("cmd") or "")
        for pattern, message in DANGEROUS_BASH_PATTERNS:
            if re.search(pattern, command, re.IGNORECASE):
                block(message)

    sys.exit(0)


if __name__ == "__main__":
    main()
