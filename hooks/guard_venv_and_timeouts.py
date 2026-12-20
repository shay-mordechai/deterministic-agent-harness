#!/usr/bin/env python3
"""Pre-tool hook enforcing single .venv hygiene, PYTHONPATH, timeout bounds, and anti-loop rules."""

import json
import re
import shlex
import sys
from pathlib import Path


def split_unquoted_segments(command: str) -> list[str]:
    """Split a shell command on unquoted control operators (&&, ||, ;, |, newline)."""
    segments: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    length = len(command)

    while i < length:
        ch = command[i]
        if escaped:
            current.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            current.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            current.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            current.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            two = command[i : i + 2]
            if two in ("&&", "||"):
                segments.append("".join(current).strip())
                current = []
                i += 2
                continue
            if ch in (";", "|", "\n"):
                segments.append("".join(current).strip())
                current = []
                i += 1
                continue
        current.append(ch)
        i += 1

    if current:
        segments.append("".join(current).strip())
    return [seg for seg in segments if seg]


def strip_prefixes(tokens: list[str]) -> tuple[list[str], bool, dict[str, str]]:
    """Strip env assignments and timeout wrappers, returning (tokens, has_timeout, env_vars)."""
    idx = 0
    has_timeout = False
    env_vars: dict[str, str] = {}
    env_var_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

    while idx < len(tokens):
        tok = tokens[idx]
        m = env_var_re.match(tok)
        if m:
            env_vars[m.group(1)] = m.group(2)
            idx += 1
            continue
        if tok == "env":
            idx += 1
            while idx < len(tokens):
                em = env_var_re.match(tokens[idx])
                if em:
                    env_vars[em.group(1)] = em.group(2)
                    idx += 1
                elif tokens[idx].startswith("-"):
                    if tokens[idx] == "-u" and idx + 1 < len(tokens):
                        idx += 2
                    else:
                        idx += 1
                else:
                    break
            continue
        if tok == "timeout":
            has_timeout = True
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                if tokens[idx] in ("-k", "-s", "--kill-after", "--signal"):
                    idx += 2
                else:
                    idx += 1
            if idx < len(tokens):
                idx += 1
            continue
        break

    return tokens[idx:], has_timeout, env_vars


def uses_deprecated_venv(token: str) -> str | None:
    """Detect references to legacy venv or venv_clean directories (ignoring canonical .venv)."""
    parts = Path(token).parts
    for bad in ("venv_clean", "venv"):
        if bad in parts:
            return bad
    return None


def check_segment(segment: str) -> str | None:
    """Validate one shell segment and return a blocking reason if it violates guardrails."""
    head = segment.split("<<", 1)[0].strip()
    if not head:
        return None

    try:
        raw_tokens = shlex.split(head)
    except ValueError:
        raw_tokens = head.split()

    tokens, has_timeout, env_vars = strip_prefixes(raw_tokens)
    if not tokens:
        return None

    exe = tokens[0]
    args = tokens[1:]

    # 1. Block deprecated venv paths (enforce single canonical ./.venv)
    bad_venv = uses_deprecated_venv(exe)
    if bad_venv is None:
        for arg in args:
            bad_venv = uses_deprecated_venv(arg)
            if bad_venv:
                break
    if bad_venv:
        return (
            f"BLOCKED (venv guard): Deprecated '{bad_venv}' path detected. "
            "Use canonical './.venv/bin/...' or 'make test-unit' / './scripts/fast_verify.sh'."
        )

    # 2. Block bare system Python/tooling calls
    bare_tools = ("python", "python3", "pytest", "pip", "pip3", "ruff", "alembic")
    if exe in bare_tools:
        tool_name = exe.rstrip("3") if exe in ("python3", "pip3") else exe
        return (
            f"BLOCKED (venv guard): Bare '{exe}' detected. "
            f"Use './.venv/bin/{tool_name}', 'make <target>', or './scripts/fast_verify.sh'."
        )

    # 3. Block pip install mutations during automated agent runs
    is_pip_install = (exe.endswith(("/pip", "/pip3")) and "install" in args) or (
        exe.endswith(("/python", "/python3"))
        and len(args) >= 3
        and args[:2] == ["-m", "pip"]
        and "install" in args[2:]
    )
    if is_pip_install:
        return (
            "BLOCKED (dependency guard): 'pip install' is disabled during agent runs to prevent "
            "timeouts and environment drift. Ask the user before installing packages."
        )

    # 4. Block long, multi-line, or file-writing inline `python -c` invocations
    if exe.endswith(("/python", "/python3")) and "-c" in args:
        c_idx = args.index("-c")
        if c_idx + 1 < len(args):
            code = args[c_idx + 1]
            write_markers = (
                "write_text(",
                "write_bytes(",
                "writelines(",
                "shutil.",
                "open(",
                "def ",
            )
            if len(code) > 180 or "\n" in code or any(marker in code for marker in write_markers):
                return (
                    "BLOCKED (inline-script guard): Complex or file-modifying 'python -c' scripts "
                    "cause quoting errors and retry loops. Use native 'edit'/'write' tools instead."
                )

    # 5. Block alembic check against SQLite (requires the configured PostgreSQL database)
    if exe.endswith("/alembic") and "check" in args:
        db_url = env_vars.get("DATABASE_URL", "")
        if "sqlite" in db_url.lower():
            return (
                "BLOCKED (db guard): 'alembic check' cannot run against SQLite. "
                "Use 'make db-check' against the configured PostgreSQL database."
            )

    # 6. Block unbounded run_full_pytest.py runs
    if any(a.endswith("run_full_pytest.py") for a in args) and not has_timeout:
        return (
            "BLOCKED (timeout guard): Unbounded 'run_full_pytest.py' can time out. "
            "Use 'make verify' or './scripts/fast_verify.sh <target_test>'."
        )

    # 7. Enforce PYTHONPATH=. and fail-fast flags on direct pytest calls
    is_pytest = exe.endswith("/pytest") or (
        exe.endswith(("/python", "/python3")) and len(args) >= 2 and args[:2] == ["-m", "pytest"]
    )
    if is_pytest:
        is_meta_flag = any(a in ("--version", "-h", "--help", "--collect-only") for a in args)
        if not is_meta_flag:
            if "PYTHONPATH" not in env_vars:
                return (
                    "BLOCKED (import guard): 'pytest' requires 'PYTHONPATH=.'. "
                    "Prefer 'make test-unit ARGS=...' or './scripts/fast_verify.sh <test_path>'."
                )
            has_failfast = any(
                a in ("-x", "--exitfirst") or a.startswith("--maxfail") for a in args
            )
            if not has_failfast:
                return (
                    "BLOCKED (timeout guard): 'pytest' must include '--maxfail=2' or '-x'. "
                    "Prefer 'make test-unit ARGS=...' or './scripts/fast_verify.sh <test_path>'."
                )

    # 8. Prevent blocking foreground daemons and infinite watch processes
    is_blocking_daemon = (
        exe.endswith(("uvicorn", "gunicorn", "vite", "watch"))
        or (exe.endswith("celery") and any(a in ("worker", "beat", "flower") for a in args))
        or (exe == "tail" and any(a in ("-f", "-F", "--follow") for a in args))
        or (exe in ("npm", "pnpm", "yarn") and any(a in ("dev", "start") for a in args))
    )
    if is_blocking_daemon and not has_timeout:
        return (
            f"BLOCKED (timeout guard): Foreground command '{exe}' can hang the session. "
            "Wrap it with 'timeout 15s ...' or run a non-blocking check."
        )

    # 9. Require detached mode (-d) for docker/podman compose up
    if (
        exe in ("docker", "podman", "docker-compose", "podman-compose")
        and "up" in args
        and not any(a in ("-d", "--detach") for a in args)
        and not has_timeout
    ):
        return (
                "BLOCKED (timeout guard): 'compose up' without '-d' blocks the terminal. "
                "Add '-d' or wrap with 'timeout'."
            )

    return None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") != "Bash":
        return 0

    tool_input = payload.get("tool_input") or {}
    command = str(tool_input.get("command") or tool_input.get("cmd") or "").strip()
    if not command:
        return 0

    for segment in split_unquoted_segments(command):
        reason = check_segment(segment)
        if reason:
            sys.stderr.write(reason + "\n")
            return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
