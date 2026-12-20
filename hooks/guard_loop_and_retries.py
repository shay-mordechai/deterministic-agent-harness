#!/usr/bin/env python3
"""PostToolUse hook enforcing a retry cap, repeated-command loop guard, and sandbox circuit breaker."""

import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

if os.environ.get("ALLOW_LOOP_RETRY") == "1":
    sys.exit(0)

REPO_ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = Path(os.environ.get("HARNESS_STATE_DIR", ".harness"))
if not STATE_DIR.is_absolute():
    STATE_DIR = REPO_ROOT / STATE_DIR
STATE_PATH = STATE_DIR / "logs" / "loop_state.json"
MAX_CONSECUTIVE_FAILURES = 3
MAX_REPEATED_SAME_CMD = 3
STALE_WINDOW_SECONDS = 600

DEFAULT_SANDBOX_ERROR_PATTERN = (
    r"(sandbox[-_ ]?(?:spawn|exec|violation)|unknown option -c|"
    r"operation not permitted|container restriction)"
)
SANDBOX_ERROR_RE = re.compile(
    os.environ.get("HARNESS_SANDBOX_ERROR_REGEX", DEFAULT_SANDBOX_ERROR_PATTERN),
    re.IGNORECASE,
)

FAILURE_TEXT_RE = re.compile(
    r"(traceback \(most recent call last\)|^failed\b|\b\d+\s+failed\b|"
    r"error:|exit code [1-9]\d*|command failed|modulenotfounderror|"
    r"alembic\.util\.exc|assertionerror|syntaxerror)",
    re.IGNORECASE | re.MULTILINE,
)


def extract_command(payload: dict) -> str:
    """Extract raw shell command text from a hook tool payload."""
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    cmd = (
        tool_input.get("command")
        or tool_input.get("cmd")
        or payload.get("command")
        or payload.get("cmd")
        or ""
    )
    return str(cmd).strip()


def normalize_command(cmd: str) -> str:
    """Collapse leading directory prefixes and repeated whitespace for loop detection."""
    cleaned = re.sub(r"^\s*cd\s+\S+\s*&&\s*", "", cmd.strip())
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:240]


def extract_response_text(payload: dict) -> str:
    """Extract combined textual output from a tool response payload."""
    response = payload.get("tool_response")
    if response is None:
        response = payload.get("tool_result")
    if isinstance(response, dict):
        return "\n".join(
            str(response.get(k, "")) for k in ("stdout", "stderr", "output", "content", "message")
        )
    if isinstance(response, str):
        return response
    return ""


def is_failed_response(payload: dict, combined_text: str) -> bool:
    """Determine whether a tool invocation failed based on exit status or error markers."""
    response = payload.get("tool_response")
    if response is None:
        response = payload.get("tool_result")
    if isinstance(response, dict):
        for key in ("exit_code", "exitCode", "returncode", "return_code"):
            val = response.get(key)
            if isinstance(val, int):
                if val != 0:
                    return True
                return bool(SANDBOX_ERROR_RE.search(combined_text))
        if response.get("is_error") is True or response.get("isError") is True:
            return True
    return bool(FAILURE_TEXT_RE.search(combined_text) or SANDBOX_ERROR_RE.search(combined_text))


def load_state() -> dict:
    """Load persisted retry/loop state, resetting stale windows."""
    default = {
        "count": 0,
        "same_cmd_count": 0,
        "sandbox_blocked": False,
        "last_cmd": "",
        "updated_at": 0.0,
    }
    if not STATE_PATH.is_file():
        return default
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        now = dt.datetime.now(dt.UTC).timestamp()
        if now - float(data.get("updated_at", 0.0)) > STALE_WINDOW_SECONDS:
            return {**default, "updated_at": now}
        return {**default, **data}
    except (OSError, ValueError, TypeError):
        return default


def save_state(state: dict) -> None:
    """Persist retry/loop state to disk best-effort."""
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def main() -> None:
    """Evaluate PostToolUse hook payload and block repeated failures or sandbox errors."""
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        sys.exit(0)
    if not isinstance(payload, dict):
        sys.exit(0)

    now = dt.datetime.now(dt.UTC).timestamp()
    norm_cmd = normalize_command(extract_command(payload))
    combined = extract_response_text(payload)
    state = load_state()

    same_cmd_count = (
        int(state.get("same_cmd_count", 0)) + 1
        if norm_cmd and norm_cmd == state.get("last_cmd")
        else (1 if norm_cmd else 0)
    )

    if SANDBOX_ERROR_RE.search(combined):
        save_state(
            {
                "count": MAX_CONSECUTIVE_FAILURES,
                "same_cmd_count": same_cmd_count,
                "sandbox_blocked": True,
                "last_cmd": norm_cmd,
                "updated_at": now,
            }
        )
        sys.stderr.write(
            "SANDBOX CIRCUIT BREAKER: Shell execution failed due to sandbox/container restrictions.\n"
            "STOP immediately. Do NOT retry shell commands or burn tokens.\n"
            "Output a single copy-pasteable host terminal command block for the human developer.\n"
        )
        sys.exit(2)

    if not is_failed_response(payload, combined):
        save_state(
            {
                "count": 0,
                "same_cmd_count": same_cmd_count,
                "sandbox_blocked": False,
                "last_cmd": norm_cmd,
                "updated_at": now,
            }
        )
        if same_cmd_count >= MAX_REPEATED_SAME_CMD:
            sys.stderr.write(
                f"REPEATED COMMAND LOOP ({same_cmd_count}x identical command): {norm_cmd}\n"
                "Avoid re-running the same command without new edits or narrowing scope to target files.\n"
            )
            sys.exit(2)
        sys.exit(0)

    count = int(state.get("count", 0)) + 1
    save_state(
        {
            "count": count,
            "same_cmd_count": same_cmd_count,
            "sandbox_blocked": bool(state.get("sandbox_blocked")),
            "last_cmd": norm_cmd,
            "updated_at": now,
        }
    )
    if count >= MAX_CONSECUTIVE_FAILURES:
        sys.stderr.write(
            f"RETRY CAP REACHED ({count} consecutive command failures).\n"
            "STOP blind edits immediately. Delegate failing output to a read-only "
            "analysis sub-agent, return to planning, or escalate to the human developer.\n"
        )
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
