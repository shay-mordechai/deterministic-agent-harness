#!/usr/bin/env python3
"""Read-only deep audit of CLI agent telemetry (session-store.db,
session-state/*/events.jsonl, and telemetry/vcs-links.json).

Produces privacy-safe aggregate metrics for optimizing Harnesses, Hooks, Skills,
and model routing toward cheaper models with lower token spend.
Never reads auth.json, credentials, env_secret, or dumps raw prompts/secrets.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

# Strict runtime error rules applied only to failed tool results to reduce noise.
ERROR_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "ENV_PATH",
        re.compile(
            r"command not found|exit(?:ed with)?(?: code)?\s*127\b|No such file or directory",
            re.IGNORECASE,
        ),
    ),
    (
        "MISSING_MODULE",
        re.compile(
            r"ModuleNotFoundError:\s*No module named|ImportError:\s*cannot import",
            re.IGNORECASE,
        ),
    ),
    (
        "TEST_BOOTSTRAP",
        re.compile(
            r"ValueError:\s*No API key was provided|Missing required env", re.IGNORECASE
        ),
    ),
    (
        "DB_DRIVER_OR_TX",
        re.compile(
            r"psycopg2?\.ProgrammingError|set_session cannot be used inside a transaction|No module named 'psycopg",
            re.IGNORECASE,
        ),
    ),
    (
        "PRECOMMIT_HOOK",
        re.compile(r"No module named pre_commit|hook .* failed", re.IGNORECASE),
    ),
    (
        "RLS_OR_ORM",
        re.compile(
            r"sqlalchemy\.exc\.NoResultFound|ObjectDeletedError|row-level security policy",
            re.IGNORECASE,
        ),
    ),
    (
        "REDIS_STATE",
        re.compile(
            r"idempotency claim mechanism|Duplicate webhook detected", re.IGNORECASE
        ),
    ),
    (
        "GIT_CONFLICT_LOCK",
        re.compile(
            r"index\.lock|would be overwritten by merge|CONFLICT \(|cannot lock ref",
            re.IGNORECASE,
        ),
    ),
    (
        "PERMISSION_DENIED",
        re.compile(r"Permission denied|EACCES|Operation not permitted", re.IGNORECASE),
    ),
    (
        "TIMEOUT",
        re.compile(r"timed out|TimeoutExpired|deadline exceeded", re.IGNORECASE),
    ),
    (
        "SYNTAX_OR_TYPE",
        re.compile(
            r"SyntaxError:|IndentationError:|TypeError:|AttributeError:", re.IGNORECASE
        ),
    ),
    ("ASSERTION_FAIL", re.compile(r"AssertionError:|^\s*FAILED\s+", re.MULTILINE)),
]

LIBRARY_PATH_RE = re.compile(
    r"(?:^|[/\s'\"=])(?:\.?venv|site-packages|node_modules|\.git/objects)(?:/|$)"
)
# Avoid flagging normal `.venv/bin/python` shell invocations as library bloat.
LIBRARY_CMD_RE = re.compile(
    r"(?:^|[/\s'\"=])(?:site-packages|node_modules|\.git/objects)(?:/|$)"
)

SECRET_REDACT_RES = [
    re.compile(
        r"(?i)(token|password|passwd|secret|api[_-]?key|authorization)\s*[:=]\s*['\"]?[^\s'\",;&]+"
    ),
    re.compile(r"(?i)postgres(?:ql)?(?:\+\w+)?://[^\s'\"`]+"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b(?:sk|ghp|gho|xoxb|AIza)[A-Za-z0-9_-]{12,}\b"),
]

CMD_SKIP_PREFIXES = {"env", "sudo", "timeout", "time", "nohup", "command", "exec"}
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


def redact(text: str, max_len: int = 120) -> str:
    """Mask likely secrets and credentials before emitting any signature."""
    out = text
    for pat in SECRET_REDACT_RES:
        out = pat.sub("<REDACTED>", out)
    out = " ".join(out.split())
    return out[:max_len]


def normalize_cmd(cmd: str) -> str:
    """Reduce a shell command to a stable family + subcommand for grouping."""
    segment = re.split(r"&&|\|\||;|\n", cmd.strip())[0].strip()
    tokens = segment.split()
    cleaned: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        base = tok.rsplit("/", 1)[-1]
        if not cleaned and base in CMD_SKIP_PREFIXES:
            i += 1
            if base == "timeout" and i < len(tokens):
                i += 1
            continue
        cleaned.append(base)
        i += 1
        if len(cleaned) >= 2:
            break
    if not cleaned:
        return "<empty>"
    if cleaned[0] in {"python", "python3"} and "-m" in tokens[:4]:
        m_idx = tokens.index("-m")
        if m_idx + 1 < len(tokens):
            return f"python -m {tokens[m_idx + 1]}"
    subcmd_tools = {
        "git",
        "alembic",
        "ruff",
        "docker",
        "podman",
        "make",
        "npm",
        "npx",
        "pip",
        "uv",
        "opencode",
    }
    if (
        cleaned[0] in subcmd_tools
        and len(cleaned) >= 2
        and not cleaned[1].startswith("-")
    ):
        return f"{cleaned[0]} {cleaned[1]}"
    return cleaned[0]


def pearson_r(xs: list[float], ys: list[float]) -> float | None:
    """Compute Pearson correlation coefficient, or None if sample is too small."""
    n = len(xs)
    if n < 3:
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0 or dy == 0:
        return None
    return round(num / (dx * dy), 3)


def percentile(values: list[int], pct: float) -> int:
    """Nearest-rank percentile for non-empty integer lists."""
    if not values:
        return 0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(pct / 100.0 * len(s)) - 1))
    return s[idx]


def parse_iso_date(value: str | None) -> str | None:
    """Extract YYYY-MM-DD date string from an ISO timestamp."""
    if not value:
        return None
    m = re.match(r"(\d{4}-\d{2}-\d{2})", str(value))
    return m.group(1) if m else None


def analyze_session_store(
    db_path: Path, split_date: str | None, repo_filter: str | None
) -> dict[str, Any]:
    """Query exact token and cost metrics read-only from session-store.db."""
    if not db_path.exists():
        return {"error": f"{db_path} not found"}

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA table_info('assistant_usage_events')")
        usage_cols = {row[1] for row in cur.fetchall()}

        cur.execute(
            "SELECT id AS sid, repository, branch, created_at AS session_created_at FROM sessions"
        )
        sessions_meta: dict[str, dict[str, Any]] = {}
        for row in cur.fetchall():
            repo = row["repository"] or ""
            if repo_filter and repo_filter.lower() not in repo.lower():
                continue
            sessions_meta[row["sid"]] = {
                "repository": repo,
                "branch": row["branch"] or "",
                "date": parse_iso_date(row["session_created_at"]),
            }

        wanted_cols = [
            c
            for c in (
                "session_id",
                "turn_index",
                "agent_id",
                "model",
                "usage_model",
                "input_tokens",
                "output_tokens",
                "cache_read_tokens",
                "cache_write_tokens",
                "reasoning_tokens",
                "total_nano_aiu",
                "request_multiplier",
                "duration_ms",
            )
            if c in usage_cols
        ]
        cur.execute(f"SELECT {', '.join(wanted_cols)} FROM assistant_usage_events")

        buckets: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "events": 0,
                "sessions": set(),
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_read_tokens": 0,
                "cache_write_tokens": 0,
                "reasoning_tokens": 0,
                "nano_aiu": 0,
                "multiplier": 0.0,
                "duration_ms": 0,
            }
        )
        period_buckets: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "events": 0,
                "sessions": set(),
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_read_tokens": 0,
                "cache_write_tokens": 0,
                "reasoning_tokens": 0,
                "nano_aiu": 0,
                "multiplier": 0.0,
            }
        )
        session_tokens: dict[str, int] = Counter()

        for row in cur.fetchall():
            sid = row["session_id"]
            if repo_filter and sid not in sessions_meta:
                continue
            model = row["model"] or row["usage_model"] or "unknown"
            inp = int(row["input_tokens"] or 0)
            out = int(row["output_tokens"] or 0)
            cread = int(row["cache_read_tokens"] or 0)
            cwrite = int(row["cache_write_tokens"] or 0)
            reas = int(row["reasoning_tokens"] or 0)
            aiu = int(row["total_nano_aiu"] or 0)
            mult = float(row["request_multiplier"] or 0.0)
            dur = int(row["duration_ms"] or 0)

            b = buckets[model]
            b["events"] += 1
            b["sessions"].add(sid)
            b["input_tokens"] += inp
            b["output_tokens"] += out
            b["cache_read_tokens"] += cread
            b["cache_write_tokens"] += cwrite
            b["reasoning_tokens"] += reas
            b["nano_aiu"] += aiu
            b["multiplier"] += mult
            b["duration_ms"] += dur
            session_tokens[sid] += inp + out + cread + cwrite

            if split_date:
                s_date = sessions_meta.get(sid, {}).get("date")
                period = (
                    "after"
                    if (s_date and s_date >= split_date)
                    else "before"
                    if s_date
                    else "unknown"
                )
                pb = period_buckets[period]
                pb["events"] += 1
                pb["sessions"].add(sid)
                pb["input_tokens"] += inp
                pb["output_tokens"] += out
                pb["cache_read_tokens"] += cread
                pb["cache_write_tokens"] += cwrite
                pb["reasoning_tokens"] += reas
                pb["nano_aiu"] += aiu
                pb["multiplier"] += mult

        def finalize(src: dict[str, dict[str, Any]]) -> dict[str, Any]:
            res: dict[str, Any] = {}
            for k, v in sorted(
                src.items(), key=lambda kv: kv[1]["events"], reverse=True
            ):
                denom_prompt = (
                    v["input_tokens"] + v["cache_read_tokens"] + v["cache_write_tokens"]
                )
                n_sess = len(v["sessions"])
                n_ev = v["events"]
                res[k] = {
                    "events": n_ev,
                    "sessions": n_sess,
                    "input_tokens": v["input_tokens"],
                    "output_tokens": v["output_tokens"],
                    "cache_read_tokens": v["cache_read_tokens"],
                    "cache_write_tokens": v["cache_write_tokens"],
                    "reasoning_tokens": v["reasoning_tokens"],
                    "cache_hit_pct": round(
                        100.0 * v["cache_read_tokens"] / denom_prompt, 1
                    )
                    if denom_prompt
                    else 0.0,
                    "reasoning_share_pct": round(
                        100.0 * v["reasoning_tokens"] / v["output_tokens"], 1
                    )
                    if v["output_tokens"]
                    else 0.0,
                    "avg_prompt_ctx_per_call": round(denom_prompt / n_ev)
                    if n_ev
                    else 0,
                    "avg_tokens_per_session": round(
                        (denom_prompt + v["output_tokens"]) / n_sess
                    )
                    if n_sess
                    else 0,
                    "total_aiu": round(v["nano_aiu"] / 1e9, 4),
                    "total_multiplier": round(v["multiplier"], 2),
                    "avg_duration_ms": round(v.get("duration_ms", 0) / n_ev)
                    if n_ev and "duration_ms" in v
                    else None,
                }
            return res

        cur.execute("SELECT session_id, file_path, tool_name FROM session_files")
        lib_file_touches = 0
        seen_sf: Counter[tuple[str, str]] = Counter()
        for sid, fpath, _tname in cur.fetchall():
            if repo_filter and sid not in sessions_meta:
                continue
            fp = fpath or ""
            if LIBRARY_PATH_RE.search(fp):
                lib_file_touches += 1
            seen_sf[(sid, fp)] += 1
        dup_file_touches = sum(c - 1 for c in seen_sf.values() if c > 1)

        return {
            "sessions_matched": len(sessions_meta),
            "by_model": finalize(buckets),
            "by_period": finalize(period_buckets) if split_date else {},
            "session_files_library_touches": lib_file_touches,
            "session_files_duplicate_touches": dup_file_touches,
            "allowed_session_ids": set(sessions_meta.keys()) if repo_filter else None,
            "session_tokens": dict(session_tokens),
        }
    finally:
        conn.close()


def analyze_events_jsonl(
    events_path: Path,
    allowed_sessions: set[str] | None,
    split_date: str | None,
) -> dict[str, Any]:
    """Stream an events.jsonl file or session-state directory to measure hooks,
    tool failures, output token bloat, retry loops, and runtime error signatures."""
    if not events_path.exists():
        return {"error": f"{events_path} not found"}

    single_file = events_path.is_file()
    if single_file:
        event_files = [events_path]
    else:
        event_files = sorted(events_path.glob("*/events.jsonl"))
        if not event_files and (events_path / "events.jsonl").is_file():
            event_files = [events_path / "events.jsonl"]

    event_types: Counter[str] = Counter()
    hook_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "success": 0, "fail": 0, "unknown": 0}
    )
    tool_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"calls": 0, "fails": 0, "sizes": []}
    )
    cmd_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"calls": 0, "fails": 0, "sizes": []}
    )
    error_counts: Counter[str] = Counter()
    library_reads = 0
    total_retries = 0
    retry_output_chars = 0
    invalid_lines = 0

    session_tool_counts: list[float] = []
    session_err_counts: list[float] = []
    period_corr: dict[str, tuple[list[float], list[float]]] = {
        "before": ([], []),
        "after": ([], []),
    }
    session_records: list[dict[str, Any]] = []

    for events_file in event_files:
        sid = events_file.stem if single_file else events_file.parent.name
        if allowed_sessions is not None and sid not in allowed_sessions:
            continue

        seen_tool_results: set[str] = set()
        seen_cmds: Counter[str] = Counter()
        seen_reads: Counter[str] = Counter()
        sess_tools = 0
        sess_fails = 0
        sess_out_chars = 0
        sess_date: str | None = None
        last_cmd_sig: str | None = None
        sess_consec_retries = 0

        with events_file.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    ev = json.loads(raw_line)
                except json.JSONDecodeError:
                    invalid_lines += 1
                    continue

                if sess_date is None:
                    sess_date = parse_iso_date(ev.get("timestamp"))

                etype = str(ev.get("type") or "unknown")
                event_types[etype] += 1
                data = ev.get("data") or {}
                if not isinstance(data, dict):
                    continue

                hook_type = data.get("hookType")
                if hook_type:
                    hs = hook_stats[str(hook_type)]
                    hs["total"] += 1
                    succ = data.get("success")
                    if succ is True:
                        hs["success"] += 1
                    elif succ is False:
                        hs["fail"] += 1
                    else:
                        hs["unknown"] += 1

                inp = data.get("input") if isinstance(data.get("input"), dict) else {}
                t_res = (
                    inp.get("toolResult")
                    if isinstance(inp.get("toolResult"), dict)
                    else None
                )
                if t_res is not None:
                    call_id = str(data.get("toolCallId") or inp.get("toolCallId") or "")
                    if call_id:
                        if call_id in seen_tool_results:
                            continue
                        seen_tool_results.add(call_id)

                    t_name = str(
                        inp.get("toolName") or data.get("toolName") or "unknown"
                    )
                    t_args = (
                        inp.get("toolArgs")
                        if isinstance(inp.get("toolArgs"), dict)
                        else {}
                    )
                    res_type = str(t_res.get("resultType") or "").lower()
                    res_text = str(t_res.get("textResultForLlm") or "")
                    res_len = len(res_text)

                    is_fail = res_type in {
                        "failure",
                        "error",
                        "denied",
                        "cancelled",
                        "timeout",
                    } or (data.get("success") is False)
                    if (
                        not is_fail
                        and res_text
                        and re.search(
                            r"exited with(?: code)?\s*[1-9]\d*|traceback \(most recent call last\):",
                            res_text,
                            re.IGNORECASE,
                        )
                    ):
                        is_fail = True

                    sess_tools += 1
                    sess_out_chars += res_len
                    ts = tool_stats[t_name]
                    ts["calls"] += 1
                    ts["sizes"].append(res_len)
                    if is_fail:
                        ts["fails"] += 1
                        sess_fails += 1

                    # Flag library path inspection without penalizing `.venv/bin/python`.
                    for key in ("path", "file_path", "filePath"):
                        val = str(t_args.get(key) or "")
                        if val and LIBRARY_PATH_RE.search(val):
                            library_reads += 1
                            break
                    else:
                        cmd_val = str(t_args.get("command") or "")
                        if cmd_val and LIBRARY_CMD_RE.search(cmd_val):
                            library_reads += 1

                    fpath = str(
                        t_args.get("path")
                        or t_args.get("file_path")
                        or t_args.get("filePath")
                        or ""
                    )
                    if fpath:
                        seen_reads[fpath] += 1

                    cmd = t_args.get("command")
                    if isinstance(cmd, str) and cmd.strip():
                        fam = normalize_cmd(cmd)
                        cs = cmd_stats[fam]
                        cs["calls"] += 1
                        cs["sizes"].append(res_len)
                        if is_fail:
                            cs["fails"] += 1

                        cmd_sig = redact(cmd, max_len=160)
                        seen_cmds[cmd_sig] += 1
                        if seen_cmds[cmd_sig] > 1:
                            total_retries += 1
                            retry_output_chars += res_len
                        if cmd_sig == last_cmd_sig:
                            sess_consec_retries += 1
                        last_cmd_sig = cmd_sig

                    if is_fail and res_text:
                        matched_any = False
                        for cat, pat in ERROR_RULES:
                            if pat.search(res_text):
                                error_counts[cat] += 1
                                matched_any = True
                        if not matched_any:
                            error_counts["OTHER_FAILURE"] += 1

        if sess_tools > 0:
            session_tool_counts.append(float(sess_tools))
            session_err_counts.append(float(sess_fails))
            if split_date and sess_date:
                bucket_key = "after" if sess_date >= split_date else "before"
                period_corr[bucket_key][0].append(float(sess_tools))
                period_corr[bucket_key][1].append(float(sess_fails))

            session_records.append(
                {
                    "session_id": sid,
                    "date": sess_date,
                    "tool_results": sess_tools,
                    "tool_fails": sess_fails,
                    "fail_per_tool": round(sess_fails / sess_tools, 3),
                    "output_approx_tokens": round(sess_out_chars / 4),
                    "dup_reads": sum(c - 1 for c in seen_reads.values() if c > 1),
                    "consec_retries": sess_consec_retries,
                }
            )

    def summarize_stats(
        raw: dict[str, dict[str, Any]], top_n: int = 12
    ) -> list[dict[str, Any]]:
        rows = []
        for k, v in raw.items():
            sizes = v["sizes"]
            total_chars = sum(sizes)
            calls = v["calls"]
            rows.append(
                {
                    "name": k,
                    "calls": calls,
                    "fails": v["fails"],
                    "fail_rate_pct": round(100.0 * v["fails"] / calls, 1)
                    if calls
                    else 0.0,
                    "total_approx_tokens": round(total_chars / 4),
                    "avg_approx_tokens": round((total_chars / calls) / 4)
                    if calls
                    else 0,
                    "p95_approx_tokens": round(percentile(sizes, 95) / 4),
                }
            )
        rows.sort(key=lambda r: r["total_approx_tokens"], reverse=True)
        return rows[:top_n]

    top_bloat_cmds = summarize_stats(cmd_stats, top_n=12)
    top_fail_cmds = sorted(
        [r for r in summarize_stats(cmd_stats, top_n=50) if r["fails"] > 0],
        key=lambda r: (r["fails"], r["fail_rate_pct"]),
        reverse=True,
    )[:10]

    return {
        "sessions_scanned": len(session_records),
        "invalid_lines": invalid_lines,
        "top_event_types": dict(event_types.most_common(12)),
        "hooks": dict(sorted(hook_stats.items())),
        "tools_by_output_tokens": summarize_stats(tool_stats, top_n=12),
        "cmds_by_output_tokens": top_bloat_cmds,
        "cmds_by_failures": top_fail_cmds,
        "error_categories": dict(error_counts.most_common()),
        "library_path_touches": library_reads,
        "repeated_cmd_retries": total_retries,
        "retry_output_approx_tokens": round(retry_output_chars / 4),
        "tools_vs_fails_r": pearson_r(session_tool_counts, session_err_counts),
        "period_correlation": {
            p: {
                "sessions": len(xs),
                "avg_fail_per_tool": round(sum(ys) / sum(xs), 3) if sum(xs) else None,
                "tools_vs_fails_r": pearson_r(xs, ys),
            }
            for p, (xs, ys) in period_corr.items()
        }
        if split_date
        else {},
        "top_expensive_sessions": sorted(
            session_records, key=lambda r: r["output_approx_tokens"], reverse=True
        )[:5],
    }


def analyze_vcs_links(vcs_path: Path, session_tokens: dict[str, int]) -> dict[str, Any]:
    """Summarize commit-to-session linkage from telemetry/vcs-links.json."""
    if not vcs_path.exists():
        return {"present": False}
    try:
        data = json.loads(vcs_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return {"present": True, "error": "unreadable"}
    commits = data.get("commits") or {}
    by_session: Counter[str] = Counter()
    for info in commits.values():
        if isinstance(info, dict) and info.get("session"):
            by_session[str(info["session"])] += 1
    total_commits = sum(by_session.values())
    linked_tokens = sum(session_tokens.get(s, 0) for s in by_session)
    return {
        "present": True,
        "total_linked_commits": total_commits,
        "sessions_with_commits": len(by_session),
        "avg_tokens_per_linked_commit": round(linked_tokens / total_commits)
        if total_commits and linked_tokens
        else None,
    }


DEFAULT_SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent / "examples" / "sample_session.jsonl"
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Deep read-only audit of CLI agent logs."
    )
    parser.add_argument(
        "input_path",
        nargs="?",
        type=Path,
        default=None,
        help="Path to an events JSONL file or telemetry directory "
        "(default: examples/sample_session.jsonl).",
    )
    parser.add_argument(
        "--input",
        dest="input_opt",
        type=Path,
        default=None,
        help="Explicit input path alternative to the positional argument.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Telemetry root directory containing session-store.db and session-state/.",
    )
    parser.add_argument(
        "--repo",
        type=str,
        default=None,
        help="Filter sessions by repository substring.",
    )
    parser.add_argument(
        "--split-date",
        type=str,
        default=None,
        help="YYYY-MM-DD for before/after harness comparison.",
    )
    parser.add_argument(
        "--json-out", type=Path, default=None, help="Write full sanitized JSON report."
    )
    args = parser.parse_args()

    target = args.input_opt or args.input_path
    if target is None:
        target = args.data_dir if args.data_dir is not None else DEFAULT_SAMPLE_PATH

    store: dict[str, Any]
    events: dict[str, Any]
    vcs: dict[str, Any]
    if target.is_dir():
        if (target / "session-state").is_dir() or (
            target / "session-store.db"
        ).exists():
            store = analyze_session_store(
                target / "session-store.db", args.split_date, args.repo
            )
            allowed = store.pop("allowed_session_ids", None)
            sess_tokens = store.pop("session_tokens", {})
            events = analyze_events_jsonl(
                target / "session-state", allowed, args.split_date
            )
            vcs = analyze_vcs_links(target / "telemetry/vcs-links.json", sess_tokens)
        else:
            store = {"error": f"{target / 'session-store.db'} not found"}
            events = analyze_events_jsonl(target, None, args.split_date)
            vcs = {"present": False}
    elif target.is_file():
        store = {"error": f"Session store unavailable for direct JSONL input: {target}"}
        events = analyze_events_jsonl(target, None, args.split_date)
        vcs = {"present": False}
    else:
        store = {"error": f"{target} not found"}
        events = {"error": f"{target} not found"}
        vcs = {"present": False}

    print("=== 1. EXACT TOKEN & CACHE METRICS (session-store.db) ===")
    if "error" in store:
        print(f"  {store['error']}")
    else:
        print(
            f"  Matched sessions: {store['sessions_matched']} | lib_file_touches={store['session_files_library_touches']} | dup_file_touches={store['session_files_duplicate_touches']}"
        )
        for model, st in store["by_model"].items():
            print(
                f"  - {model}: ev={st['events']} sess={st['sessions']} "
                f"in={st['input_tokens']} out={st['output_tokens']} "
                f"cache_r={st['cache_read_tokens']} ({st['cache_hit_pct']}%) "
                f"reas={st['reasoning_tokens']} ({st['reasoning_share_pct']}% of out) "
                f"avg_ctx={st['avg_prompt_ctx_per_call']} tok/sess={st['avg_tokens_per_session']} "
                f"aiu={st['total_aiu']} mult={st['total_multiplier']}"
            )
        if store.get("by_period"):
            print("  Before/After split:")
            for p, st in store["by_period"].items():
                print(
                    f"    * {p}: ev={st['events']} sess={st['sessions']} cache_hit={st['cache_hit_pct']}% avg_ctx={st['avg_prompt_ctx_per_call']} tok/sess={st['avg_tokens_per_session']}"
                )

    print("\n=== 2. HOOKS, TOOL BLOAT & RETRY LOOPS (events.jsonl) ===")
    if "error" in events:
        print(f"  {events['error']}")
    else:
        print(
            f"  Sessions scanned: {events['sessions_scanned']} | invalid_lines={events['invalid_lines']} | lib_path_touches={events['library_path_touches']}"
        )
        print(
            f"  Repeated cmd retries: {events['repeated_cmd_retries']} (~{events['retry_output_approx_tokens']} wasted output tokens) | r(tools,fails)={events['tools_vs_fails_r']}"
        )
        if events.get("period_correlation"):
            for p, st in events["period_correlation"].items():
                print(
                    f"    * {p}: sess={st['sessions']} fail/tool={st['avg_fail_per_tool']} r={st['tools_vs_fails_r']}"
                )
        print(
            f"  Event types (top 10): {dict(list(events['top_event_types'].items())[:10])}"
        )
        if events["hooks"]:
            print("  Hooks:")
            for h, hs in events["hooks"].items():
                print(
                    f"    * {h}: total={hs['total']} ok={hs['success']} fail={hs['fail']} unknown={hs['unknown']}"
                )
        if events["error_categories"]:
            print("  Error categories:")
            for cat, cnt in events["error_categories"].items():
                print(f"    * {cat:<20} {cnt}")
        if events["cmds_by_output_tokens"]:
            print("  Top commands by output token bloat:")
            for row in events["cmds_by_output_tokens"][:8]:
                print(
                    f"    * {row['name']:<24} calls={row['calls']:<4} fails={row['fails']:<3} ({row['fail_rate_pct']}%) total~tok={row['total_approx_tokens']:<7} avg={row['avg_approx_tokens']} p95={row['p95_approx_tokens']}"
                )
        if events["cmds_by_failures"]:
            print("  Top commands by failures:")
            for row in events["cmds_by_failures"][:8]:
                print(
                    f"    * {row['name']:<24} fails={row['fails']:<3} / {row['calls']:<4} ({row['fail_rate_pct']}%)"
                )

    print("\n=== 3. COMMIT LINKAGE (vcs-links.json) ===")
    print(f"  {json.dumps(vcs, ensure_ascii=False)}")

    if args.json_out:
        report = {"store": store, "events": events, "vcs": vcs}
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"\nWrote sanitized report to {args.json_out}")


if __name__ == "__main__":
    main()
