#!/usr/bin/env python3
"""Read-only harness ROI audit across CLI telemetry and session databases.

Measures:
- Exact token/cache/AIU cost breakdown (inclusive input_tokens semantics)
- Hook failure root causes (postToolUse, agentStop, preToolUse)
- Skill activations, content sizes, and not-found misses
- Session database cost, tokens, and errors by model and agent
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SECRET_RES = [
    re.compile(
        r"(?i)(token|password|passwd|secret|api[_-]?key|authorization)\s*[:=]\s*['\"]?[^\s'\",;&]+"
    ),
    re.compile(r"(?i)postgres(?:ql)?(?:\+\w+)?://[^\s'\"`]+"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]


def redact(s: str, max_len: int = 140) -> str:
    """Redact potential credentials and collapse whitespace."""
    out = s
    for pat in SECRET_RES:
        out = pat.sub("<REDACTED>", out)
    return " ".join(out.split())[:max_len]


def audit_store_db(db_path: Path) -> None:
    print("=== 1. AGENT COST & CACHE BREAKDOWN (session-store.db) ===")
    if not db_path.exists():
        print(f"  {db_path} not found")
        return
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT COALESCE(model, 'unknown') AS model,
                   COUNT(*) AS ev,
                   COUNT(DISTINCT session_id) AS sess,
                   SUM(COALESCE(input_tokens, 0)) AS inp,
                   SUM(COALESCE(output_tokens, 0)) AS outp,
                   SUM(COALESCE(cache_read_tokens, 0)) AS cr,
                   SUM(COALESCE(cache_write_tokens, 0)) AS cw,
                   SUM(COALESCE(reasoning_tokens, 0)) AS reas,
                   SUM(COALESCE(total_nano_aiu, 0)) AS nano
            FROM assistant_usage_events
            GROUP BY model
            ORDER BY nano DESC
            """
        )
        for r in cur.fetchall():
            inp, outp, cr, cw, reas, nano = (
                r["inp"],
                r["outp"],
                r["cr"],
                r["cw"],
                r["reas"],
                r["nano"],
            )
            uncached = max(0, inp - cr - cw)
            cache_pct = 100.0 * cr / inp if inp else 0.0
            reas_pct = 100.0 * reas / outp if outp else 0.0
            print(
                f"  - {r['model']}: ev={r['ev']} sess={r['sess']} aiu={nano / 1e9:.2f} "
                f"avg_inp={inp / r['ev']:,.0f} cache_hit={cache_pct:.1f}% "
                f"uncached={uncached:,} cw={cw:,} out={outp:,} (reas={reas_pct:.1f}%)"
            )
    finally:
        conn.close()


def audit_events_log(events_path: Path) -> None:
    print("\n=== 2. AGENT HOOKS, SKILLS & LARGE OUTPUTS (events.jsonl) ===")
    if not events_path.exists():
        print(f"  {events_path} not found")
        return
    if events_path.is_file():
        paths = [events_path]
    else:
        paths = sorted(events_path.glob("*/events.jsonl"))
        if not paths and (events_path / "events.jsonl").is_file():
            paths = [events_path / "events.jsonl"]
    hook_errors: Counter[str] = Counter()
    pretool_blocks: Counter[str] = Counter()
    skill_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"loads": 0, "found": 0, "miss": 0, "lengths": []}
    )
    large_outputs: list[tuple[int, str, str]] = []
    exec_errors: Counter[str] = Counter()

    for path in paths:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                etype = str(ev.get("type") or "")
                data = ev.get("data") or {}
                if not isinstance(data, dict):
                    continue

                if etype == "hook.end" and data.get("success") is False:
                    htype = str(data.get("hookType") or "unknown")
                    err = data.get("error") or {}
                    msg = (
                        err.get("message", str(err))
                        if isinstance(err, dict)
                        else str(err)
                    )
                    hook_errors[f"{htype}: {redact(msg, 120)}"] += 1

                elif etype == "tool.execution_complete":
                    tel = data.get("toolTelemetry") or {}
                    props = tel.get("properties") or {}
                    rprops = tel.get("restrictedProperties") or {}
                    metrics = tel.get("metrics") or {}
                    sname = rprops.get("skillName")
                    if sname:
                        st = skill_stats[str(sname)]
                        st["loads"] += 1
                        if str(props.get("found")).lower() == "true":
                            st["found"] += 1
                        else:
                            st["miss"] += 1
                        if isinstance(metrics.get("skillContentLength"), (int, float)):
                            st["lengths"].append(int(metrics["skillContentLength"]))

                    res = data.get("result") or {}
                    content = res.get("content") if isinstance(res, dict) else None
                    rtok = metrics.get("result_token_count")
                    if isinstance(content, str) and len(content) >= 15000:
                        large_outputs.append(
                            (
                                len(content),
                                str(data.get("model") or "unknown"),
                                str(rtok),
                            )
                        )

                    if data.get("success") is False:
                        err = data.get("error") or {}
                        msg = (
                            err.get("message", str(err))
                            if isinstance(err, dict)
                            else str(err)
                        )
                        short = redact(msg, 95)
                        if "preToolUse hook" in msg:
                            pretool_blocks[short] += 1
                        else:
                            exec_errors[short] += 1

    print("  Hook failures (grouped, redacted):")
    for msg, cnt in hook_errors.most_common(12):
        print(f"    * {cnt:>3}x {msg}")

    if pretool_blocks:
        print("  preToolUse hook denials/errors:")
        for msg, cnt in pretool_blocks.most_common(8):
            print(f"    * {cnt:>3}x {msg}")

    print("  Other tool.execution_complete failures:")
    for msg, cnt in exec_errors.most_common(10):
        print(f"    * {cnt:>3}x {msg}")

    print("  Skill telemetry:")
    if skill_stats:
        for sname, st in sorted(
            skill_stats.items(), key=lambda kv: kv[1]["loads"], reverse=True
        ):
            avg_len = (
                round(sum(st["lengths"]) / len(st["lengths"])) if st["lengths"] else 0
            )
            print(
                f"    * {sname:<30} loads={st['loads']:<3} found={st['found']} miss={st['miss']} avg_len={avg_len} chars"
            )
    else:
        print("    (no skillName telemetry entries found)")

    print(f"  Large tool outputs (>=15k chars): count={len(large_outputs)}")
    for sz, model, rtok in sorted(large_outputs, reverse=True)[:5]:
        print(f"    * {sz:>6} chars  result_token_count={rtok}  model={model}")


def audit_agent_db(db_path: Path) -> None:
    print("\n=== 3. SESSION DB COST, TOKENS & ERRORS BY MODEL/AGENT ===")
    if not db_path.exists():
        print(f"  {db_path} not found")
        return
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        cur.execute("SELECT data FROM session_message WHERE type = 'assistant'")
        stats: dict[tuple[str, str], dict[str, Any]] = defaultdict(
            lambda: {
                "msgs": 0,
                "cost": 0.0,
                "inp": 0,
                "outp": 0,
                "reas": 0,
                "cr": 0,
                "cw": 0,
                "errs": 0,
            }
        )
        err_msgs: Counter[str] = Counter()
        for (raw,) in cur.fetchall():
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            model_info = obj.get("model") or {}
            model_id = (
                f"{model_info.get('providerID', '?')}/{model_info.get('id', '?')}"
            )
            agent = str(obj.get("agent") or "unknown")
            tok = obj.get("tokens") or {}
            cache = tok.get("cache") or {}

            b = stats[(model_id, agent)]
            b["msgs"] += 1
            b["cost"] += float(obj.get("cost") or 0.0)
            b["inp"] += int(tok.get("input") or 0)
            b["outp"] += int(tok.get("output") or 0)
            b["reas"] += int(tok.get("reasoning") or 0)
            b["cr"] += int(cache.get("read") or 0)
            b["cw"] += int(cache.get("write") or 0)
            err = obj.get("error")
            if isinstance(err, dict) and (err.get("type") or err.get("message")):
                b["errs"] += 1
                err_msgs[
                    f"{model_id}: {err.get('type', '?')} - {redact(str(err.get('message', '')), 80)}"
                ] += 1

        for (model_id, agent), b in sorted(
            stats.items(), key=lambda kv: kv[1]["msgs"], reverse=True
        ):
            prompt_tot = b["inp"] + b["cr"] + b["cw"]
            # Display assumes tokens.input excludes cache tokens; verify with 1-2 rows if needed.
            hit_excl = 100.0 * b["cr"] / prompt_tot if prompt_tot else 0.0
            print(
                f"  - {model_id} [{agent}]: msgs={b['msgs']} cost={b['cost']:.4f} "
                f"in={b['inp']:,} cr={b['cr']:,} cw={b['cw']:,} out={b['outp']:,} "
                f"reas={b['reas']:,} cache_pct(excl)={hit_excl:.1f}% errs={b['errs']}"
            )
        if err_msgs:
            print("  Assistant errors:")
            for msg, cnt in err_msgs.most_common(8):
                print(f"    * {cnt:>3}x {msg}")
    finally:
        conn.close()


DEFAULT_SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent / "examples" / "sample_session.jsonl"
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only harness ROI audit for agent logs."
    )
    parser.add_argument(
        "input_path",
        nargs="?",
        type=Path,
        default=None,
        help="Path to an events JSONL file or directory "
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
        "--store-db",
        type=Path,
        default=None,
        help="Optional path to a session-store.sqlite database.",
    )
    parser.add_argument(
        "--session-db",
        type=Path,
        default=None,
        help="Optional path to an agent session sqlite database.",
    )
    args = parser.parse_args()

    target = args.input_opt or args.input_path or DEFAULT_SAMPLE_PATH
    if args.store_db is not None:
        audit_store_db(args.store_db)
    audit_events_log(target)
    if args.session_db is not None:
        audit_agent_db(args.session_db)


if __name__ == "__main__":
    main()
