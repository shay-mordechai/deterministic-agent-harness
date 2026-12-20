#!/usr/bin/env python3
"""
Audit before/after ROI, credit spend, token usage, wall-clock duration,
and prevented failures across editor session JSONL logs and agent session SQLite DBs,
combined with Git rework history and passive hook telemetry.
"""

import argparse
import json
import os
import re
import sqlite3
import subprocess
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

# Failure signatures scoped strictly to execution/edit outputs (excludes read-only tools)
FAILURE_PATTERNS = {
    "env_missing_cmd": re.compile(r"command not found", re.IGNORECASE),
    "python_import_err": re.compile(
        r"ModuleNotFoundError|No module named|ImportError", re.IGNORECASE
    ),
    "alembic_db_err": re.compile(
        r"alembic/config\.py|alembic\.util\.exc|OperationalError|IntegrityError",
        re.IGNORECASE,
    ),
    "test_or_assert_fail": re.compile(
        r"AssertionError|=== FAILURES ===|\bFAILED\s+tests/", re.IGNORECASE
    ),
    "hook_policy_block": re.compile(
        r"TEST PROTECTION VIOLATION|protect_tests|guard_ci|guard_secrets|py_guard",
        re.IGNORECASE,
    ),
}

SKILL_PATH_RE = re.compile(r"skills/([a-zA-Z0-9_-]+)/SKILL\.md")
SYNTH_SKILL_RE = re.compile(r"\bsynth-skill-[a-zA-Z0-9_-]+\b")
CREDITS_RE = re.compile(r"([\d.]+)\s+credits?", re.IGNORECASE)
USER_REQUEST_RE = re.compile(r"<userRequest>(.*?)</userRequest>", re.DOTALL)
CORRECTION_RE = re.compile(
    r"\b(fix|wrong|broken|failed|error|revert|undo|bug|not working|mistake|still fails)\b",
    re.IGNORECASE,
)

EXEC_AND_EDIT_TOOLS = {
    "run_in_terminal",
    "apply_patch",
    "create_file",
    "createFile",
    "edit_files",
    "editFiles",
    "Bash",
    "Edit",
    "Write",
}

READ_ONLY_TOOLS = {
    "read_file",
    "grep_search",
    "file_search",
    "memory",
    "get_errors",
    "synth_skill",
}


def parse_iso_utc(date_str: str) -> datetime:
    """Parse YYYY-MM-DD or full ISO-8601 timestamp into a UTC-aware datetime."""
    if len(date_str) == 10:
        return datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=UTC)
    dt = datetime.fromisoformat(date_str)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def detect_git_cutoff(repo_dir: str) -> datetime:
    """Auto-detect the first commit introducing harness hooks/skills."""
    cmd = [
        "git",
        "-C",
        repo_dir,
        "log",
        "--reverse",
        "--format=%aI",
        "--",
        "hooks",
        "skills",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    dates = [
        parse_iso_utc(line.strip()) for line in proc.stdout.splitlines() if line.strip()
    ]
    if dates:
        return dates[0]
    return datetime(2026, 11, 19, 0, 0, 0, tzinfo=UTC)


def _user_home_roots(subpath: str) -> list[Path]:
    """Build candidate paths across configured user config directories."""
    home = Path(os.environ.get("HOME") or Path.home())
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config"))
    raw = [config_home / subpath]
    extra_roots = os.environ.get("AGENT_CONFIG_ROOTS", "")
    for entry in extra_roots.split(os.pathsep):
        if entry.strip():
            raw.append(Path(entry.strip()) / subpath)
    return list({p.resolve() for p in raw if p.is_dir()})


def _editor_data_dir() -> str:
    """Return the editor user-data directory name from the environment."""
    return os.environ.get("EDITOR_USER_DATA_DIR", "editor")


def discover_session_jsonl_files(repo_keyword: str = "") -> list[Path]:
    """Locate editor chatSessions/*.jsonl files across configured config roots."""
    roots = _user_home_roots(f"{_editor_data_dir()}/User/workspaceStorage")
    keyword = repo_keyword.lower()
    matched: set[Path] = set()
    for root in roots:
        for ws_dir in root.iterdir():
            if not ws_dir.is_dir():
                continue
            chat_dir = ws_dir / "chatSessions"
            if not chat_dir.is_dir():
                continue

            ws_json = ws_dir / "workspace.json"
            ws_matches = not keyword
            if not ws_matches and ws_json.is_file():
                try:
                    ws_matches = (
                        keyword
                        in ws_json.read_text(encoding="utf-8", errors="ignore").lower()
                    )
                except OSError:
                    pass

            for session_file in chat_dir.glob("*.jsonl"):
                resolved_file = session_file.resolve()
                if ws_matches:
                    matched.add(resolved_file)
                    continue
                try:
                    content = resolved_file.read_text(encoding="utf-8", errors="ignore")
                    if keyword in content.lower():
                        matched.add(resolved_file)
                except OSError:
                    continue

    return sorted(matched)


def discover_agent_session_dbs() -> list[Path]:
    """Locate editor agentSessionData/*/session.db files."""
    roots = _user_home_roots(f"{_editor_data_dir()}/agentSessionData")
    matched: set[Path] = set()
    for root in roots:
        for db_path in root.glob("*/session.db"):
            matched.add(db_path.resolve())
    return sorted(matched)


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def _decode_blob(val: object) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="ignore")
    if isinstance(val, str):
        return val
    return ""


def parse_agent_session_db(db_path: Path, repo_keyword: str = "") -> dict | None:
    """Reconstruct normalized request telemetry from an agentSessionData session.db file."""
    kw = repo_keyword.lower()
    session_id = db_path.parent.name
    if session_id.startswith("default-"):
        # Normalize aliased default-* folders to their underlying session UUID if present
        session_id = session_id.removeprefix("default-")

    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except sqlite3.Error:
        return None

    try:
        if not _table_exists(conn, "turns"):
            return None

        turns = conn.execute(
            "SELECT id, event_id, checkpoint_ref FROM turns"
        ).fetchall()
        if not turns:
            return None

        # Filter sessions to the target repository using file_edits, metadata, or terminal output
        repo_matched = not kw
        if kw and _table_exists(conn, "file_edits"):
            for row in conn.execute("SELECT DISTINCT file_path FROM file_edits"):
                if kw in str(row["file_path"] or "").lower():
                    repo_matched = True
                    break

        if not repo_matched and kw and _table_exists(conn, "session_metadata"):
            for row in conn.execute("SELECT key, value FROM session_metadata"):
                if (
                    kw in str(row["key"] or "").lower()
                    or kw in str(row["value"] or "").lower()
                ):
                    repo_matched = True
                    break

        if not repo_matched and kw and _table_exists(conn, "terminal_outputs"):
            for row in conn.execute("SELECT output FROM terminal_outputs"):
                if kw in _decode_blob(row["output"]).lower():
                    repo_matched = True
                    break

        if not repo_matched:
            return None

        # Extract session timestamp from reasoning_timing or file mtime
        creation_dt: datetime | None = None
        if _table_exists(conn, "reasoning_timing"):
            timing_row = conn.execute(
                "SELECT MIN(started_at) AS min_ts FROM reasoning_timing"
            ).fetchone()
            if timing_row and timing_row["min_ts"]:
                try:
                    creation_dt = parse_iso_utc(str(timing_row["min_ts"]))
                except ValueError:
                    creation_dt = None

        if creation_dt is None:
            creation_dt = datetime.fromtimestamp(db_path.stat().st_mtime, tz=UTC)

        usage_by_turn: dict[str, dict] = {}
        if _table_exists(conn, "turn_usage"):
            for row in conn.execute("SELECT turn_id, usage FROM turn_usage"):
                try:
                    parsed_usage = json.loads(row["usage"])
                    if isinstance(parsed_usage, dict):
                        usage_by_turn[row["turn_id"]] = parsed_usage
                        sdk_sid = (
                            parsed_usage.get("_meta", {})
                            .get("editor.modelCall", {})
                            .get("sdkSessionId")
                        )
                        if isinstance(sdk_sid, str) and sdk_sid:
                            session_id = sdk_sid
                except (json.JSONDecodeError, AttributeError):
                    continue

        parts_by_turn: dict[str, list[dict]] = defaultdict(list)
        synth_skills_by_turn: dict[str, list[str]] = defaultdict(list)
        if _table_exists(conn, "assistant_response_parts"):
            for row in conn.execute(
                "SELECT turn_id, parts FROM assistant_response_parts"
            ):
                raw_parts = str(row["parts"] or "")
                for synth_id in SYNTH_SKILL_RE.findall(raw_parts):
                    synth_skills_by_turn[row["turn_id"]].append(synth_id)
                try:
                    parsed_parts = json.loads(raw_parts)
                    if isinstance(parsed_parts, list):
                        for part in parsed_parts:
                            if not isinstance(part, dict):
                                continue
                            parts_by_turn[row["turn_id"]].append(part)
                            tc_id = str(part.get("toolCallId") or "")
                            if (
                                tc_id.startswith("synth-skill-")
                                and tc_id not in synth_skills_by_turn[row["turn_id"]]
                            ):
                                synth_skills_by_turn[row["turn_id"]].append(tc_id)
                except json.JSONDecodeError:
                    continue

        outputs_by_turn: dict[str, list[str]] = defaultdict(list)
        if _table_exists(conn, "terminal_outputs"):
            for row in conn.execute("SELECT turn_id, output FROM terminal_outputs"):
                text = _decode_blob(row["output"])
                if text:
                    outputs_by_turn[row["turn_id"]].append(text)

        edits_by_turn: dict[str, list[str]] = defaultdict(list)
        if _table_exists(conn, "file_edits"):
            for row in conn.execute(
                "SELECT turn_id, file_path, edit_type FROM file_edits"
            ):
                edits_by_turn[row["turn_id"]].append(
                    f"{row['edit_type']}: {row['file_path']}"
                )

        normalized_requests: list[dict] = []
        for turn in turns:
            tid = turn["id"]
            usage = usage_by_turn.get(tid, {})
            response_items: list[dict] = []

            for synth_id in synth_skills_by_turn.get(tid, []):
                response_items.append(
                    {
                        "kind": "toolInvocationSerialized",
                        "toolId": "synth_skill",
                        "synthSkillId": synth_id,
                    }
                )

            for part in parts_by_turn.get(tid, []):
                if part.get("kind") == "toolCall":
                    tc_id = str(part.get("toolCallId") or "")
                    if tc_id.startswith("synth-skill-"):
                        continue
                    response_items.append(
                        {
                            "kind": "toolInvocationSerialized",
                            "toolId": part.get("toolName")
                            or part.get("name")
                            or "tool",
                            "rawPart": part,
                        }
                    )

            for out_text in outputs_by_turn.get(tid, []):
                response_items.append(
                    {
                        "kind": "toolInvocationSerialized",
                        "toolId": "run_in_terminal",
                        "terminalOutput": out_text,
                    }
                )

            for edit_desc in edits_by_turn.get(tid, []):
                response_items.append(
                    {
                        "kind": "toolInvocationSerialized",
                        "toolId": "edit_files",
                        "fileEdit": edit_desc,
                    }
                )

            normalized_requests.append(
                {
                    "promptTokens": int(usage.get("inputTokens") or 0),
                    "completionTokens": int(usage.get("outputTokens") or 0),
                    "response": response_items,
                }
            )

        return {
            "session_id": session_id,
            "path": str(db_path),
            "created_at": creation_dt,
            "requests": normalized_requests,
        }
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def extract_tool_result_text(result_obj: object) -> str:
    """Extract plain string outputs from a legacy toolCallResults entry."""
    chunks: list[str] = []
    if isinstance(result_obj, str):
        chunks.append(result_obj)
    elif isinstance(result_obj, dict):
        content = result_obj.get("content")
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("value"), str):
                    chunks.append(item["value"])
    return "\n".join(chunks)


def parse_session_file(path: Path) -> dict | None:
    """Reconstruct normalized request telemetry from legacy or modern editor JSONL logs."""
    creation_dt: datetime | None = None
    session_id = path.stem
    requests_by_idx: dict[int, dict] = defaultdict(dict)
    req_array_len = 0
    cli_events: list[dict] = []

    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue

                kind = ev.get("kind")
                k = ev.get("k")
                v = ev.get("v")
                if (
                    kind is None
                    and isinstance(ev.get("type"), str)
                    and isinstance(ev.get("data"), dict)
                ):
                    cli_events.append(ev)
                    data = ev["data"]
                    if isinstance(data.get("sessionId"), str) and data["sessionId"]:
                        session_id = data["sessionId"]
                    if creation_dt is None and isinstance(ev.get("timestamp"), str):
                        try:
                            creation_dt = parse_iso_utc(ev["timestamp"])
                        except ValueError:
                            pass
                    continue

                if kind == 0 and isinstance(v, dict):
                    if isinstance(v.get("sessionId"), str) and v["sessionId"]:
                        session_id = v["sessionId"]
                    ms = v.get("creationDate")
                    if isinstance(ms, (int, float)) and ms > 0:
                        creation_dt = datetime.fromtimestamp(ms / 1000.0, tz=UTC)
                    init_reqs = v.get("requests")
                    if isinstance(init_reqs, list):
                        for idx, req_obj in enumerate(init_reqs):
                            if isinstance(req_obj, dict):
                                requests_by_idx[idx].update(req_obj)
                        req_array_len = len(init_reqs)

                elif kind == 2 and k == ["requests"] and isinstance(v, list):
                    for offset, req_obj in enumerate(v):
                        if isinstance(req_obj, dict):
                            requests_by_idx[req_array_len + offset].update(req_obj)
                    req_array_len += len(v)

                elif (
                    kind == 2
                    and isinstance(k, list)
                    and len(k) == 3
                    and k[0] == "requests"
                    and isinstance(k[1], int)
                    and k[2] == "response"
                    and isinstance(v, list)
                ):
                    requests_by_idx[k[1]].setdefault("response", []).extend(v)

                elif (
                    kind == 1
                    and isinstance(k, list)
                    and len(k) == 3
                    and k[0] == "requests"
                    and isinstance(k[1], int)
                ):
                    requests_by_idx[k[1]][k[2]] = v
    except OSError:
        return None

    if not requests_by_idx and cli_events:
        response_items: list[dict] = []
        for ev in cli_events:
            data = ev.get("data") or {}
            etype = str(ev.get("type") or "")
            inp = data.get("input") if isinstance(data.get("input"), dict) else {}
            tool_result = (
                inp.get("toolResult") if isinstance(inp.get("toolResult"), dict) else {}
            )
            if (
                etype == "tool.execution_complete"
                or tool_result
                or isinstance(data.get("toolTelemetry"), dict)
            ):
                tool_name = str(inp.get("toolName") or data.get("toolName") or "tool")
                args = (
                    inp.get("toolArgs") if isinstance(inp.get("toolArgs"), dict) else {}
                )
                result_type = str(tool_result.get("resultType") or "").lower()
                output = str(tool_result.get("textResultForLlm") or "")
                if isinstance(data.get("result"), dict):
                    content = data["result"].get("content")
                    if isinstance(content, str) and content:
                        output = content
                response_items.append(
                    {
                        "kind": "toolInvocationSerialized",
                        "toolId": tool_name,
                        "command": args.get("command"),
                        "path": args.get("path") or args.get("file_path"),
                        "output": output,
                        "resultError": result_type
                        in {
                            "failure",
                            "error",
                            "denied",
                            "cancelled",
                            "timeout",
                        }
                        or data.get("success") is False,
                    }
                )
        if response_items:
            requests_by_idx[0]["response"] = response_items

    if not requests_by_idx:
        return None

    if creation_dt is None:
        creation_dt = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)

    return {
        "session_id": session_id,
        "path": str(path),
        "created_at": creation_dt,
        "requests": [requests_by_idx[idx] for idx in sorted(requests_by_idx)],
    }


def compute_git_rework(repo_dir: str, cutoff_iso: str) -> dict[str, dict[str, int]]:
    """Measure non-merge fix/hotfix/revert commit ratios before and after cutoff."""
    stats = {}
    for label, flag in [
        ("before", f"--before={cutoff_iso}"),
        ("after", f"--after={cutoff_iso}"),
    ]:
        cmd = ["git", "-C", repo_dir, "log", flag, "--no-merges", "--format=%s"]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        subjects = [s.strip() for s in proc.stdout.splitlines() if s.strip()]
        fixes = sum(
            1
            for s in subjects
            if re.match(r"^(fix|hotfix|revert)(\(|:|\b)", s, re.IGNORECASE)
        )
        stats[label] = {"total": len(subjects), "fixes": fixes}
    return stats


def load_passive_hook_logs(repo_dir: str, cutoff: datetime) -> Counter:
    """Count blocked events recorded directly by logs/hook_events.jsonl."""
    log_path = Path(
        os.environ.get(
            "HOOK_EVENTS_LOG", str(Path(repo_dir) / "logs" / "hook_events.jsonl")
        )
    )
    counts: Counter = Counter()
    if not log_path.is_file():
        return counts

    for line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        ts_raw = rec.get("timestamp")
        if isinstance(ts_raw, str):
            try:
                if parse_iso_utc(ts_raw) < cutoff:
                    continue
            except ValueError:
                pass
        action = str(rec.get("action") or "")
        if action.startswith("blocked"):
            counts[rec.get("hook", "hook")] += 1
    return counts


def make_empty_cohort() -> dict:
    return {
        "sessions": 0,
        "requests": 0,
        "correction_requests": 0,
        "tool_rounds": 0,
        "elapsed_ms": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "credits": 0.0,
        "failures": Counter(),
        "skills_loaded": Counter(),
    }


DEFAULT_SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent / "examples" / "sample_session.jsonl"
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit editor agent harness ROI")
    parser.add_argument(
        "input_path",
        nargs="?",
        type=Path,
        default=None,
        help="Path to an editor session JSONL file or directory "
        "(default: examples/sample_session.jsonl).",
    )
    parser.add_argument(
        "--input",
        dest="input_opt",
        type=Path,
        default=None,
        help="Explicit input path alternative to the positional argument.",
    )
    parser.add_argument("--repo", default=".", help="Path to target git repository")
    parser.add_argument(
        "--repo-keyword",
        default=os.environ.get("REPO_KEYWORD", ""),
        help="Optional repository keyword filter.",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Discover editor sessions from configured user data directories.",
    )
    parser.add_argument(
        "--cutoff",
        default=None,
        help="Cutoff date YYYY-MM-DD (auto-detected if omitted)",
    )
    parser.add_argument(
        "--hourly-rate",
        type=float,
        default=300.0,
        help="Engineering hourly rate in local currency units",
    )
    parser.add_argument(
        "--cost-per-credit",
        type=float,
        default=0.15,
        help="Estimated cost per credit in local currency units",
    )
    args = parser.parse_args()

    cutoff = parse_iso_utc(args.cutoff) if args.cutoff else detect_git_cutoff(args.repo)
    if args.discover:
        jsonl_files = discover_session_jsonl_files(args.repo_keyword)
        db_files = discover_agent_session_dbs()
    else:
        target = args.input_opt or args.input_path or DEFAULT_SAMPLE_PATH
        db_files = []
        if target.is_file():
            jsonl_files = [target]
        elif target.is_dir():
            jsonl_files = sorted(target.glob("**/*.jsonl"))
        else:
            print(f"Input path not found: {target}")
            jsonl_files = []

    parsed_sessions: list[dict] = []
    for p in jsonl_files:
        parsed = parse_session_file(p)
        if parsed is not None:
            parsed_sessions.append(parsed)
    for db_path in db_files:
        parsed = parse_agent_session_db(db_path, args.repo_keyword)
        if parsed is not None:
            parsed_sessions.append(parsed)

    # Deduplicate sessions by sessionId across JSONL and SQLite agentSessionData stores
    deduped_sessions: dict[str, dict] = {}
    for parsed in parsed_sessions:
        sid = parsed["session_id"]
        if sid not in deduped_sessions or len(parsed["requests"]) > len(
            deduped_sessions[sid]["requests"]
        ):
            deduped_sessions[sid] = parsed

    sessions = sorted(deduped_sessions.values(), key=lambda s: s["created_at"])
    print(
        f"Discovered {len(sessions)} unique non-empty editor agent sessions (Cutoff: {cutoff.date().isoformat()})\n"
    )
    if not sessions:
        return

    by_day = Counter(s["created_at"].date().isoformat() for s in sessions)
    print(
        "Unique sessions by date:",
        ", ".join(f"{d} ({c})" for d, c in sorted(by_day.items())),
        "\n",
    )

    cohorts = {"before": make_empty_cohort(), "after": make_empty_cohort()}

    for sess in sessions:
        bucket = cohorts["after"] if sess["created_at"] >= cutoff else cohorts["before"]
        bucket["sessions"] += 1

        for req in sess["requests"]:
            bucket["requests"] += 1
            res = req.get("result") if isinstance(req.get("result"), dict) else {}
            meta = res.get("metadata") if isinstance(res.get("metadata"), dict) else {}
            timings = res.get("timings") if isinstance(res.get("timings"), dict) else {}

            # 1. Elapsed duration (avoid treating epoch timestamps like timeSpentWaiting as durations)
            duration_ms = 0
            if (
                isinstance(req.get("elapsedMs"), (int, float))
                and 0 < req["elapsedMs"] < 86_400_000
            ):
                duration_ms = int(req["elapsedMs"])
            elif (
                isinstance(timings.get("totalElapsed"), (int, float))
                and 0 < timings["totalElapsed"] < 86_400_000
            ):
                duration_ms = int(timings["totalElapsed"])
            elif (
                isinstance(req.get("timestamp"), (int, float))
                and isinstance(req.get("responseTimestamp"), (int, float))
                and req["responseTimestamp"] >= req["timestamp"]
            ):
                diff = int(req["responseTimestamp"] - req["timestamp"])
                if 0 < diff < 86_400_000:
                    duration_ms = diff
            bucket["elapsed_ms"] += duration_ms

            # 2. Credit usage (modern top-level credits vs. legacy result.details)
            if isinstance(req.get("credits"), (int, float)):
                bucket["credits"] += float(req["credits"])
            else:
                credit_match = CREDITS_RE.search(str(res.get("details") or ""))
                if credit_match:
                    bucket["credits"] += float(credit_match.group(1))

            # 3. Token counts (modern top-level vs. legacy result.metadata)
            bucket["prompt_tokens"] += int(
                req.get("promptTokens") or meta.get("promptTokens") or 0
            )
            bucket["completion_tokens"] += int(
                req.get("completionTokens") or meta.get("outputTokens") or 0
            )

            # 4. Human correction signal (ignore hidden transcript turns; inspect modern/legacy prompt)
            user_prompt = ""
            msg_obj = req.get("message")
            if isinstance(msg_obj, dict) and isinstance(msg_obj.get("text"), str):
                user_prompt = msg_obj["text"]
            else:
                rendered_msgs = meta.get("renderedUserMessage") or []
                user_raw = " ".join(
                    m.get("text", "") for m in rendered_msgs if isinstance(m, dict)
                )
                req_match = USER_REQUEST_RE.search(user_raw)
                user_prompt = req_match.group(1) if req_match else user_raw

            is_hidden = bool(req.get("hiddenFromTranscript"))
            if not is_hidden and user_prompt and CORRECTION_RE.search(user_prompt):
                bucket["correction_requests"] += 1

            # 5. Legacy toolCallRounds + toolCallResults extraction
            rounds = meta.get("toolCallRounds") or []
            if rounds:
                bucket["tool_rounds"] += len(rounds)
                tool_id_to_name: dict[str, str] = {}
                for rnd in rounds:
                    if not isinstance(rnd, dict):
                        continue
                    for tc in rnd.get("toolCalls") or []:
                        if not isinstance(tc, dict):
                            continue
                        tc_id = tc.get("id", "")
                        tc_name = tc.get("name", "")
                        tc_args = str(tc.get("arguments", ""))
                        if tc_id:
                            tool_id_to_name[tc_id] = tc_name
                        for skill_name in SKILL_PATH_RE.findall(tc_args):
                            bucket["skills_loaded"][skill_name] += 1

                results_map = meta.get("toolCallResults") or {}
                for tc_id, res_obj in results_map.items():
                    if tool_id_to_name.get(tc_id) not in EXEC_AND_EDIT_TOOLS:
                        continue
                    output_text = extract_tool_result_text(res_obj)
                    if not output_text:
                        continue
                    for fail_cat, pattern in FAILURE_PATTERNS.items():
                        if pattern.search(output_text):
                            bucket["failures"][fail_cat] += 1

            # 6. Modern response stream extraction (toolInvocationSerialized events)
            resp_items = req.get("response") or []
            if not rounds and isinstance(resp_items, list):
                for item in resp_items:
                    if (
                        not isinstance(item, dict)
                        or item.get("kind") != "toolInvocationSerialized"
                    ):
                        continue
                    tool_id = str(item.get("toolId") or "")
                    serialized_item = json.dumps(item, ensure_ascii=False)

                    for skill_name in SKILL_PATH_RE.findall(serialized_item):
                        bucket["skills_loaded"][skill_name] += 1

                    if tool_id == "synth_skill":
                        synth_id = str(item.get("synthSkillId") or "synth-skill")
                        bucket["skills_loaded"][f"synth-skill ({synth_id[:20]})"] += 1
                        continue

                    bucket["tool_rounds"] += 1

                    if tool_id in READ_ONLY_TOOLS:
                        continue
                    if (
                        item.get("resultError") is True
                        or tool_id in EXEC_AND_EDIT_TOOLS
                    ):
                        for fail_cat, pattern in FAILURE_PATTERNS.items():
                            if pattern.search(serialized_item):
                                bucket["failures"][fail_cat] += 1

    git_stats = compute_git_rework(args.repo, cutoff.isoformat())
    passive_blocks = load_passive_hook_logs(args.repo, cutoff)
    if passive_blocks:
        cohorts["after"]["failures"]["hook_policy_block"] += sum(
            passive_blocks.values()
        )

    for label in ("before", "after"):
        c = cohorts[label]
        r = max(c["requests"], 1)
        total_non_hook_fails = sum(
            v for k, v in c["failures"].items() if k != "hook_policy_block"
        )
        corr_pct = (c["correction_requests"] / r) * 100
        g = git_stats[label]
        fix_pct = (g["fixes"] / max(g["total"], 1)) * 100

        print(
            f"=== {label.upper()} | Unique Sessions: {c['sessions']} | Requests: {c['requests']} ==="
        )
        print(
            f"  Avg Credits / Request        : {c['credits'] / r:.2f} (Total: {c['credits']:.1f} credits)"
        )
        print(f"  Avg Prompt Tokens / Request  : {c['prompt_tokens'] / r:,.0f}")
        print(f"  Avg Tool Calls / Request     : {c['tool_rounds'] / r:.1f}")
        print(
            f"  Avg Elapsed Time / Request   : {(c['elapsed_ms'] / r) / 60000:.1f} min"
        )
        print(
            f"  Human Correction Rate        : {corr_pct:.1f}% ({c['correction_requests']}/{c['requests']})"
        )
        print(
            f"  In-Loop Tool Failures / Req  : {total_non_hook_fails / r:.2f} (Total: {total_non_hook_fails})"
        )
        print(f"  Hook Policy Blocks           : {c['failures']['hook_policy_block']}")
        print(
            f"  Git Fix-Commit Ratio         : {fix_pct:.1f}% ({g['fixes']}/{g['total']} commits)"
        )
        if c["failures"]:
            breakdown = ", ".join(f"{k}={v}" for k, v in c["failures"].most_common())
            print(f"  Failure Breakdown            : {breakdown}")
        print()

    b, a = cohorts["before"], cohorts["after"]
    if b["requests"] > 0 and a["requests"] > 0:
        b_fail_rate = (
            sum(v for k, v in b["failures"].items() if k != "hook_policy_block")
            / b["requests"]
        )
        a_fail_rate = (
            sum(v for k, v in a["failures"].items() if k != "hook_policy_block")
            / a["requests"]
        )
        prevented_failures = max(0.0, (b_fail_rate - a_fail_rate) * a["requests"])

        b_cred_rate = b["credits"] / b["requests"]
        a_cred_rate = a["credits"] / a["requests"]
        saved_credits = max(0.0, (b_cred_rate - a_cred_rate) * a["requests"])

        b_min_rate = (b["elapsed_ms"] / b["requests"]) / 60000.0
        a_min_rate = (a["elapsed_ms"] / a["requests"]) / 60000.0
        saved_wait_hrs = max(0.0, ((b_min_rate - a_min_rate) * a["requests"]) / 60.0)
        saved_debug_hrs = (
            prevented_failures * 12.0 + a["failures"]["hook_policy_block"] * 10.0
        ) / 60.0

        total_saved_hrs = saved_wait_hrs + saved_debug_hrs
        total_saved = (
            total_saved_hrs * args.hourly_rate + saved_credits * args.cost_per_credit
        )

        print("=== ESTIMATED ROI (POST-HARNESS COHORT) ===")
        print(
            f"  In-Loop Failures Prevented   : ~{prevented_failures:.1f} runtime/env failures + {a['failures']['hook_policy_block']} hook blocks"
        )
        print(f"  Credits Saved                : ~{saved_credits:.1f} credits")
        print(f"  Agent Wait Time Saved        : ~{saved_wait_hrs:.1f} hrs")
        print(f"  Debug/Rework Time Saved      : ~{saved_debug_hrs:.1f} hrs")
        print(
            f"  Estimated Value Saved        : ~{total_saved:,.0f} units (@ {args.hourly_rate:.0f}/hr)"
        )

    if a["skills_loaded"]:
        print("\n=== TOP SKILLS LOADED (AFTER CUTOFF) ===")
        for skill, cnt in a["skills_loaded"].most_common(10):
            print(f"  {skill:<30}: {cnt} reads")


if __name__ == "__main__":
    main()
