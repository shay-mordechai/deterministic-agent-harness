#!/usr/bin/env python3
"""PreToolUse hook that hard-blocks AI agents from modifying existing tests or security hooks,
while permitting creation of brand-new test files and time-bounded human overrides."""

import json
import os
import re
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = Path(os.environ.get("HARNESS_STATE_DIR", ".harness"))
if not STATE_DIR.is_absolute():
    STATE_DIR = REPO_ROOT / STATE_DIR
APPROVAL_TOKEN = STATE_DIR / ".allow_test_edit"
APPROVAL_TTL_SECONDS = 900  # 15-minute window for supervised existing-test edits

TEST_PATH_PATTERNS = (
    r"(^|[/'\"\s:])tests(/|$|[/'\"\s:])",
    r"(^|[/'\"\s:])__tests__(/|$|[/'\"\s:])",
    r"(^|[/'\"\s:])test_[^/'\"\s:]+\.py\b",
    r"[^/'\"\s:]+_test\.py\b",
    r"(^|[/'\"\s:])conftest\.py\b",
    r"[^/'\"\s:]+\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)\b",
)

# Infrastructure and approval artifacts are always off-limits to agents (even for new files)
INFRA_PATH_PATTERNS = (
    r"(^|[/'\"\s:])scripts/verify_harness\.sh\b",
    r"(^|[/'\"\s:])config/settings(?:\.example)?\.json\b",
    r"(^|[/'\"\s:])hooks(/|$|[/'\"\s:])",
    r"(^|[/'\"\s:])\.harness/\.allow_test_edit\b",
)

TEST_COMBINED = re.compile("|".join(TEST_PATH_PATTERNS))
INFRA_COMBINED = re.compile("|".join(INFRA_PATH_PATTERNS))
ALL_PROTECTED_COMBINED = re.compile("|".join(TEST_PATH_PATTERNS + INFRA_PATH_PATTERNS))

PATCH_HEADER_RE = re.compile(
    r"^\*{3}\s+(Update|Add|Delete)\s+File:\s+(.+)$",
    re.MULTILINE,
)

BASH_MUTATOR_PATTERNS = (
    re.compile(r"\b(rm|mv|cp|sed|awk|perl|patch|truncate|dd|install|touch|ln|chmod)\b"),
    re.compile(r"\bgit\s+(apply|checkout|restore|rm|mv|reset)\b"),
    re.compile(r"\bruff\s+(format(?!\s+.*--check)|check\s+.*--fix)\b"),
    re.compile(r"(\bpython3?\s+-c\b|\bnode\s+-e\b|<<\s*['\"]?\w+)"),
)

BASH_REDIRECT_TO_PROTECTED = re.compile(
    r"(?:>>?|\btee\b(?:\s+-a)?)\s*[^|;&\n]*(?:"
    + "|".join(TEST_PATH_PATTERNS + INFRA_PATH_PATTERNS)
    + r")"
)


def has_human_override() -> bool:
    """Return True if launched with ALLOW_TEST_EDIT=1 or within a valid 15-min approval token."""
    if os.environ.get("ALLOW_TEST_EDIT") == "1":
        return True

    if APPROVAL_TOKEN.is_file():
        age = time.time() - APPROVAL_TOKEN.stat().st_mtime
        if age <= APPROVAL_TTL_SECONDS:
            return True
        APPROVAL_TOKEN.unlink(missing_ok=True)

    return False


def target_exists(normalized_path: str) -> bool:
    """Check whether the target file already exists on disk (relative to CWD or repo root)."""
    candidate = Path(normalized_path)
    if candidate.exists():
        return True
    rel_candidate = REPO_ROOT / normalized_path.lstrip("./")
    return rel_candidate.exists()


def block(reason: str) -> None:
    """Print a clear policy violation to stderr and exit with code 2 (hard block)."""
    sys.stderr.write(f"TEST PROTECTION VIOLATION: {reason}\n")
    sys.exit(2)


def validate_file_mutation(normalized_path: str, is_add_operation: bool, override: bool) -> None:
    """Enforce protection rules on a single target path."""
    if INFRA_COMBINED.search(normalized_path):
        block(
            f"Modifying or creating '{normalized_path}' is forbidden. "
            "Agents cannot alter verify_harness.sh, hook files, or approval tokens."
        )

    if not TEST_COMBINED.search(normalized_path):
        return

    # Permit creating brand-new test files that do not yet exist on disk
    if is_add_operation and not target_exists(normalized_path):
        return

    if override:
        return

    block(
        f"Modifying existing test '{normalized_path}' is forbidden. "
        "Fix the application code in src/ or frontend/, or authorize edits for 15 minutes "
        "in your host terminal with: touch .harness/.allow_test_edit"
    )


def main() -> None:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        sys.exit(0)

    override = has_human_override()
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    raw_input = payload.get("tool_input") or payload.get("input") or {}

    # 1. Inspect apply_patch diffs (string or dict with patch/input/diff/content text)
    patch_text = ""
    if isinstance(raw_input, str):
        patch_text = raw_input
    elif isinstance(raw_input, dict):
        for patch_key in ("patch", "input", "diff", "content"):
            if isinstance(raw_input.get(patch_key), str):
                patch_text += "\n" + raw_input[patch_key]

    if patch_text:
        for action, target in PATCH_HEADER_RE.findall(patch_text):
            normalized_target = target.strip().replace("\\", "/")
            validate_file_mutation(
                normalized_target,
                is_add_operation=(action == "Add"),
                override=override,
            )

    tool_input = raw_input if isinstance(raw_input, dict) else {}

    # 2. Validate direct file edit/write tools
    if tool_name in {
        "Edit",
        "Write",
        "MultiEdit",
        "NotebookEdit",
        "apply_patch",
        "editFiles",
        "createFile",
    }:
        is_create_tool = tool_name in {"Write", "createFile"}
        for key in ("file_path", "path", "notebook_path", "target_file"):
            raw_path = tool_input.get(key)
            if not raw_path:
                continue
            normalized = str(raw_path).replace("\\", "/")
            validate_file_mutation(
                normalized,
                is_add_operation=is_create_tool or not target_exists(normalized),
                override=override,
            )

    # 3. Block mutating Bash commands targeting protected paths (forces new tests through file tools)
    if tool_name in {"Bash", "run_in_terminal"}:
        command = str(tool_input.get("command") or tool_input.get("commandLine") or "").replace(
            "\\", "/"
        )
        if not ALL_PROTECTED_COMBINED.search(command):
            sys.exit(0)

        # Never allow Bash commands to touch infra hooks or forge the approval token
        if INFRA_COMBINED.search(command):
            block("Shell access to hooks, verify_harness.sh, or approval tokens is forbidden.")

        if override:
            sys.exit(0)

        if BASH_REDIRECT_TO_PROTECTED.search(command):
            block("Shell redirection into test files is forbidden.")

        if any(pattern.search(command) for pattern in BASH_MUTATOR_PATTERNS):
            block(
                "Shell modifications to test files are forbidden. "
                "You may only READ and RUN tests (e.g., pytest, vitest, ruff format --check)."
            )

    sys.exit(0)


if __name__ == "__main__":
    main()
