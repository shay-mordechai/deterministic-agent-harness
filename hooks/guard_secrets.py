#!/usr/bin/env python3
"""PreToolUse hook blocking direct reads, writes, or shell access to sensitive files and secrets."""

import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = Path(os.environ.get("HARNESS_STATE_DIR", ".harness"))
if not STATE_DIR.is_absolute():
    STATE_DIR = REPO_ROOT / STATE_DIR
HOOK_LOG_PATH = STATE_DIR / "logs" / "hook_events.jsonl"

# Search tools inspect patterns/metadata rather than opening secret files directly
SKIP_TOOLS = {"Grep", "Glob", "grep_search", "file_search"}

SAFE_TEMPLATE_RE = re.compile(r"\.env\.(example|sample|template)$", re.IGNORECASE)

BLOCKED_PATTERNS = (
    (r"(^|/|\s|['\"=:;])\.env(\.[^\s'\"/]+)?($|\s|['\"])", "dotenv_file"),
    (r"\.pem\b|\.key\b|\.crt\b", "private_key_or_cert"),
    (r"\.tfstate\b", "infrastructure_state"),
    (r"(^|/)storage/(?:private|sensitive)/", "sensitive_storage"),
    (r"\b[A-Z][A-Z0-9_]*SECRET[A-Z0-9_]*\b", "secret_env_var"),
    (r"\b(?:app|local)\.db\b", "local_database"),
    (r"\breset_db_schema\b", "destructive_schema_reset"),
)


def log_block(tool_name: str, hits: list[str]) -> None:
    """Append a structured audit record for ROI tracking without breaking hook execution."""
    try:
        HOOK_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": dt.datetime.now(dt.UTC).isoformat(),
            "hook": "guard_secrets",
            "tool": tool_name,
            "action": "blocked_secret_access",
            "rules": hits,
        }
        with HOOK_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def extract_targets(payload: dict) -> list[str]:
    """Collect concrete file paths and shell commands from agent or editor hook payloads."""
    targets: list[str] = []
    containers = [payload]
    if isinstance(payload.get("tool_input"), dict):
        containers.append(payload["tool_input"])

    for obj in containers:
        for key in ("file_path", "filePath", "path", "command", "cmd"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                targets.append(val.strip())
        for list_key in ("paths", "files"):
            items = obj.get(list_key)
            if isinstance(items, list):
                targets.extend(str(x).strip() for x in items if isinstance(x, str) and x.strip())
    return targets


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        sys.exit(0)

    if not isinstance(payload, dict):
        sys.exit(0)

    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    if tool_name in SKIP_TOOLS:
        sys.exit(0)

    hits: list[str] = []
    for target in extract_targets(payload):
        # Allow reading or editing non-secret template files such as .env.example
        if SAFE_TEMPLATE_RE.search(target):
            continue
        for pattern, label in BLOCKED_PATTERNS:
            if re.search(pattern, target, re.IGNORECASE):
                if label not in hits:
                    hits.append(label)

    if hits:
        log_block(tool_name, hits)
        sys.stderr.write(
            f"SECURITY VIOLATION: Blocked access matching {hits}. "
            "Use mocks, fixtures, .env.example, or /tmp paths.\n"
        )
        sys.exit(2)

    sys.exit(0)


if __name__ == "__main__":
    main()
