#!/usr/bin/env python3
"""Audit fix regressions, co-change test drift, workflow blindspots, and AST drift.

Stdlib-only static and Git-history analyzer designed to prevent recurring CI build
failures before pushing. Combines four deterministic signals:

1. Failure-family regression audit: clusters fix/hotfix/revert commits, extracts
   high-signal diff tokens, checks backend/frontend tests with word boundaries,
   and classifies [STALE?] references by assertion/mock context.
2. Co-change temporal drift: identifies tests that historically change together
   with a source file (coupling ratio) yet stopped updating while fixes kept
   landing on that file, weighted by net assertion growth.
3. Workflow paths blindspot & Test Impact Analysis (TIA): parses GitHub Actions
   paths/paths-ignore filters and detects when changed files skip a workflow that
   would run for their coupled tests.
4. AST import & signature drift: detects removed Python symbols still imported or
   patched in tests, plus breaking parameter changes in changed Python modules.

Exit codes:
  0  Audit completed cleanly (or no enabled fail-on gate triggered)
  1  One or more enabled gates triggered (--fail-on-stale / --fail-on-drift /
     --fail-on-blindspot)
  64 Invalid CLI arguments or target path is not a Git repository
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "2.1"

FIX_RE = re.compile(r"^(?:fix|hotfix|revert)(?:\(([^)]+)\))?!?:(?:\s|$)", re.IGNORECASE)
ENV_CONST_RE = re.compile(r"\b[A-Z][A-Z0-9_]{4,}\b")
IDENT_RE = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]{5,}\b")
ASSERT_LINE_RE = re.compile(
    r"\b(?:assert|expect|raises|assertRaises|assertEqual|assertIn|assertTrue|assertFalse|"
    r"toBe|toEqual|toContain|toThrow|monkeypatch|patch)\b|\.setattr\s*\("
)
CONFIG_EXTS = {
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".ini",
    ".cfg",
    ".conf",
    ".container",
    ".pod",
}
DOCKERFILE_NAMES = {"Dockerfile", "Containerfile"}

# Case-insensitive noise filter for ubiquitous language, SQL DDL, stdlib flags, and prose.
STOP_TOKENS_LOWER = {
    "abcdefghijklmnopqrstuvwxyz",
    "action",
    "actions",
    "aftereach",
    "alter",
    "ancestors",
    "annotations",
    "append",
    "ascii",
    "assert",
    "assuming",
    "async",
    "await",
    "backend",
    "beforeeach",
    "begin",
    "boolean",
    "border",
    "break",
    "cascade",
    "checkout",
    "class",
    "classname",
    "client",
    "cls",
    "column",
    "commit",
    "components",
    "config",
    "connect",
    "const",
    "constraint",
    "continue",
    "create",
    "current",
    "debug",
    "default",
    "delete",
    "depends",
    "describe",
    "detail",
    "details",
    "dict",
    "disabled",
    "document",
    "dotall",
    "enabled",
    "enforce",
    "error",
    "errors",
    "event",
    "except",
    "execute",
    "exists",
    "expect",
    "export",
    "failed",
    "false",
    "field",
    "fields",
    "filename",
    "filter",
    "finally",
    "fixme",
    "foreign",
    "format",
    "function",
    "global",
    "grant",
    "header",
    "headers",
    "height",
    "http",
    "https",
    "ignorecase",
    "import",
    "index",
    "inline",
    "items",
    "json",
    "kwargs",
    "lambda",
    "leaving",
    "length",
    "limit",
    "list",
    "localhost",
    "logger",
    "logging",
    "margin",
    "match",
    "message",
    "messages",
    "method",
    "model",
    "models",
    "module",
    "monkeypatch",
    "none",
    "nonlocal",
    "null",
    "number",
    "o_creat",
    "o_excl",
    "o_wronly",
    "object",
    "offset",
    "option",
    "optional",
    "options",
    "padding",
    "params",
    "partial",
    "pathlib",
    "pattern",
    "payload",
    "props",
    "pytest",
    "query",
    "raise",
    "reason",
    "references",
    "request",
    "response",
    "result",
    "results",
    "return",
    "revoke",
    "round_half_up",
    "schema",
    "script",
    "security",
    "select",
    "self",
    "session",
    "settings",
    "simple",
    "source",
    "state",
    "status",
    "status_code",
    "stderr",
    "stdout",
    "string",
    "style",
    "styles",
    "subprocess",
    "table",
    "target",
    "todo",
    "toml",
    "trailing",
    "true",
    "tuple",
    "typing",
    "unittest",
    "update",
    "useeffect",
    "utf8",
    "value",
    "valueerror",
    "values",
    "version",
    "warning",
    "where",
    "while",
    "width",
    "window",
    "without",
    "yaml",
    "yield",
    "__future__",
    "declare",
    "elsif",
    "fe_dir",
    "language",
    "nullif",
    "postcss",
    "ruff_bin",
    "tsconfig",
}

SKIP_DIRS = {
    "__pycache__",
    "node_modules",
    ".next",
    ".git",
    "dist",
    "build",
    ".venv",
    "venv",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "coverage",
}
SKIP_EXTS = {
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".dylib",
    ".log",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".sqlite",
    ".db",
    ".woff",
    ".woff2",
    ".ttf",
}
SKIP_FILENAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
}
TEST_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
DEFAULT_TEST_DIRS = (
    "tests",
    "test",
    "spec",
    "e2e",
    "frontend/__tests__",
    "frontend/e2e",
)

ASSERT_CONTEXT_PAT = re.compile(
    r"\b(?:assert|expect|raises|monkeypatch|patch|mock|assertEqual|assertIn|"
    r"assertTrue|assertFalse|assertRaises|setattr|toEqual|toBe|toThrow)\b"
    r"|\bfrom\s+[\w.]+\s+import\b|\bimport\s+[\w.]+"
)
GENERIC_CONFIG_BASENAMES = {
    "config.yaml",
    "config.yml",
    "config.json",
    "settings.json",
    "settings.toml",
    "package.json",
    "tsconfig.json",
    "pyproject.toml",
    "setup.cfg",
    "index.json",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "readme.md",
    "changelog.md",
}


@dataclass
class FamilyBucket:
    commits: list[str] = field(default_factory=list)
    untested_commits: list[str] = field(default_factory=list)
    tokens: Counter[str] = field(default_factory=Counter)
    token_ops: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    removed: set[str] = field(default_factory=set)
    removed_files: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    touched_tests: int = 0


@dataclass
class FuncSig:
    name: str
    min_pos: int
    max_pos: int | None  # None when *args is present
    required_kwonly: set[str]
    all_kwonly: set[str]
    has_varkw: bool
    is_method: bool


@dataclass
class WorkflowFilter:
    path: str
    include_paths: list[str]
    ignore_paths: list[str]


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def epoch_to_iso_date(epoch: int) -> str | None:
    if epoch <= 0:
        return None
    return dt.datetime.fromtimestamp(epoch, tz=dt.UTC).strftime("%Y-%m-%d")


def is_test_path(rel_path: str, test_dirs: tuple[str, ...]) -> bool:
    """Return True if a repository-relative path belongs to a test location."""
    posix = rel_path.replace("\\", "/")
    parts = Path(posix).parts
    if any(posix == td or posix.startswith(td.rstrip("/") + "/") for td in test_dirs):
        return True
    if "__tests__" in parts or "e2e" in parts:
        return True
    name = Path(posix).name
    return name.startswith("test_") or name.endswith(
        (
            "_test.py",
            ".test.ts",
            ".test.tsx",
            ".spec.ts",
            ".spec.tsx",
            ".test.js",
            ".spec.js",
        )
    )


def should_skip_file(path: Path) -> bool:
    return (
        path.name in SKIP_FILENAMES
        or path.suffix.lower() in SKIP_EXTS
        or any(part in SKIP_DIRS for part in path.parts)
    )


def detect_family(subject: str, files: list[str]) -> str:
    """Group commit by Conventional Commit scope first, otherwise top changed path."""
    match = FIX_RE.match(subject)
    if match and match.group(1):
        # Normalize multi-scope labels such as "webhooks,ssrf" into their primary scope.
        return match.group(1).split(",")[0].strip().lower()
    if files:
        parts = Path(files[0]).parts
        return "/".join(parts[:2]) if len(parts) > 1 else parts[0]
    return "uncategorized"


def is_noise_token(tok: str) -> bool:
    return (
        tok.lower() in STOP_TOKENS_LOWER
        or tok.startswith("HTTP_")
        or tok == "__future__"
    )


def extract_diff_tokens(
    diff_text: str,
) -> tuple[Counter[str], dict[str, set[str]], set[str]]:
    """Extract high-signal changed tokens, diff ops (ADDED/REMOVED/MODIFIED), and removals."""
    counts: Counter[str] = Counter()
    removed_only: set[str] = set()
    added_set: set[str] = set()
    removed_set: set[str] = set()

    for line in diff_text.splitlines():
        if line.startswith(("+++", "---", "@@")) or not line.startswith(("+", "-")):
            continue
        body = line[1:]
        tokens = set(ENV_CONST_RE.findall(body)) | set(IDENT_RE.findall(body))
        for tok in tokens:
            if is_noise_token(tok):
                continue
            counts[tok] += 1
            if line.startswith("+"):
                added_set.add(tok)
            else:
                removed_set.add(tok)

    ops: dict[str, set[str]] = {}
    for tok in added_set | removed_set:
        if tok in added_set and tok in removed_set:
            ops[tok] = {"MODIFIED"}
        elif tok in added_set:
            ops[tok] = {"ADDED"}
        else:
            ops[tok] = {"REMOVED"}
            removed_only.add(tok)

    return counts, ops, removed_only


def collect_test_files(repo: Path, test_dirs: tuple[str, ...]) -> list[tuple[str, str]]:
    """Load UTF-8 text from configured backend and frontend test directories."""
    loaded: list[tuple[str, str]] = []
    seen: set[Path] = set()

    for rel_dir in test_dirs:
        root = repo / rel_dir
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path in seen:
                continue
            if path.suffix.lower() not in TEST_EXTS or should_skip_file(path):
                continue
            seen.add(path)
            rel = str(path.relative_to(repo)).replace("\\", "/")
            loaded.append((rel, path.read_text(encoding="utf-8", errors="replace")))

    return loaded


def collect_current_source_corpus(repo: Path, test_dirs: tuple[str, ...]) -> str:
    """Concatenate tracked non-test text files at HEAD to filter false stale flags."""
    tracked = run_git(repo, "ls-files").stdout.splitlines()
    chunks: list[str] = []
    for rel in tracked:
        if is_test_path(rel, test_dirs):
            continue
        path = repo / rel
        if not path.is_file() or should_skip_file(path):
            continue
        try:
            if path.stat().st_size > 512_000:
                continue
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(chunks)


NEGATED_ASSERT_PAT = re.compile(
    r"\bnot\s+in\b"
    r"|\bassertNotIn\b"
    r"|\bassertIsNone\b"
    r"|\bassertFalse\b"
    r"|\.not\.(?:toContain|toBe|toEqual|toMatch|toHaveProperty)\b"
    r"|\bnot\s+hasattr\b"
)


def classify_reference_context(
    content: str, pat: re.Pattern[str]
) -> tuple[str, int | None]:
    """Return ('assertion'|'negative_guard'|'reference', line_no) for matches.

    Checks the matching line for negated regression assertions (for example,
    `assert "old_secret" not in text`) before scanning +/-2 lines for active
    assertions, mocks, or imports.
    """
    lines = content.splitlines()
    first_line: int | None = None
    best_kind = "reference"
    best_line: int | None = None

    for idx, line in enumerate(lines):
        if not pat.search(line):
            continue
        if first_line is None:
            first_line = idx + 1
        if NEGATED_ASSERT_PAT.search(line):
            if best_kind == "reference":
                best_kind = "negative_guard"
                best_line = idx + 1
            continue
        start = max(0, idx - 2)
        end = min(len(lines), idx + 3)
        window = "\n".join(lines[start:end])
        if ASSERT_CONTEXT_PAT.search(window):
            return "assertion", idx + 1
        if best_kind == "reference":
            best_line = idx + 1

    return best_kind, best_line if best_line is not None else first_line


def git_last_touch_map(repo: Path, paths: set[str]) -> dict[str, int]:
    """Return the most recent commit epoch timestamp for each requested path."""
    result: dict[str, int] = {}
    for rel in sorted(paths):
        out = run_git(repo, "log", "-n1", "--format=%ct", "--", rel).stdout.strip()
        if out.isdigit():
            result[rel] = int(out)
    return result


def compute_net_assertion_delta(repo: Path, test_file: str, commit_limit: int) -> int:
    """Sum net added minus removed assertion/expect lines in a test file over recent history."""
    out = run_git(
        repo, "log", "--no-merges", f"-n{commit_limit}", "-p", "--", test_file
    ).stdout
    delta = 0
    for line in out.splitlines():
        if line.startswith(("+++", "---", "@@")):
            continue
        if line.startswith("+") and ASSERT_LINE_RE.search(line[1:]):
            delta += 1
        elif line.startswith("-") and ASSERT_LINE_RE.search(line[1:]):
            delta -= 1
    return delta


def analyze_cochange_and_drift(
    repo: Path,
    test_dirs: tuple[str, ...],
    drift_limit: int,
    min_coupling: float,
    min_fixes_after: int,
) -> tuple[list[dict[str, Any]], dict[str, list[tuple[str, float]]]]:
    """Build historical source->test co-change graph and flag temporally drifted tests."""
    out = run_git(
        repo,
        "log",
        "--no-merges",
        f"-n{drift_limit}",
        "--format=@@@%ct%x1f%H%x1f%s",
        "--name-only",
    ).stdout

    source_commits: Counter[str] = Counter()
    cochanges: dict[str, Counter[str]] = defaultdict(Counter)
    last_touch: dict[str, int] = {}
    fix_timestamps: dict[str, list[int]] = defaultdict(list)

    for block in out.split("@@@"):
        lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
        if not lines or "\x1f" not in lines[0]:
            continue
        parts = lines[0].split("\x1f", 2)
        if len(parts) != 3 or not parts[0].isdigit():
            continue
        ts = int(parts[0])
        subject = parts[2]
        files = [
            f.replace("\\", "/") for f in lines[1:] if not should_skip_file(Path(f))
        ]
        is_fix = bool(FIX_RE.match(subject))

        src_files = [f for f in files if not is_test_path(f, test_dirs)]
        tst_files = [f for f in files if is_test_path(f, test_dirs)]

        for f in files:
            last_touch[f] = max(last_touch.get(f, 0), ts)

        for sf in src_files:
            source_commits[sf] += 1
            if is_fix:
                fix_timestamps[sf].append(ts)
            for tf in tst_files:
                cochanges[sf][tf] += 1

    # Export coupling lookup map for Test Impact Analysis (even when not drifted yet).
    coupling_map: dict[str, list[tuple[str, float]]] = {}
    for sf, total in source_commits.items():
        if total < 2:
            continue
        ranked = [
            (tf, round(together / total, 2))
            for tf, together in cochanges[sf].items()
            if (together / total) >= min_coupling and (repo / tf).exists()
        ]
        if ranked:
            coupling_map[sf] = sorted(ranked, key=lambda kv: (-kv[1], kv[0]))

    alerts: list[dict[str, Any]] = []
    assert_delta_cache: dict[str, int] = {}

    for sf, total in source_commits.items():
        if total < 3 or not (repo / sf).exists():
            continue
        total_fixes_on_sf = len(fix_timestamps.get(sf, ()))
        if total_fixes_on_sf < min_fixes_after:
            continue
        for tf, together in cochanges[sf].items():
            if not (repo / tf).exists():
                continue
            ratio = together / total
            if ratio < min_coupling:
                continue
            test_ts = last_touch.get(tf, 0)
            fixes_after = sum(1 for fts in fix_timestamps[sf] if fts > test_ts)
            if fixes_after < min_fixes_after:
                continue
            if tf not in assert_delta_cache:
                assert_delta_cache[tf] = compute_net_assertion_delta(
                    repo, tf, drift_limit
                )
            window_assert_delta = assert_delta_cache[tf]
            # Coupling-weighted score avoids zeroing out heavily asserted stale tests.
            src_ts = last_touch.get(sf, 0)
            stale_days = max(0, (src_ts - test_ts) // 86400)
            drift_score = round(fixes_after * ratio, 2)
            alerts.append(
                {
                    "source_file": sf,
                    "test_file": tf,
                    "coupling_ratio": round(ratio, 2),
                    "cochanges": together,
                    "source_commits": total,
                    "fixes_since_test": fixes_after,
                    "total_fixes_in_window": total_fixes_on_sf,
                    "window_assertion_delta": window_assert_delta,
                    "stale_days": stale_days,
                    "drift_score": drift_score,
                    "test_last_date": epoch_to_iso_date(test_ts),
                    "source_last_date": epoch_to_iso_date(src_ts),
                }
            )

    alerts.sort(
        key=lambda a: (
            -a["drift_score"],
            -a["fixes_since_test"],
            -a["stale_days"],
            -a["coupling_ratio"],
        )
    )
    return alerts, coupling_map


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a GitHub Actions path glob (including ** and *) into a regex."""
    pat = pattern.strip().lstrip("./")
    pat = pat.removeprefix("!")
    out: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                if i + 2 < n and pat[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    out.append("$")
    return re.compile("".join(out))


def path_matches_globs(rel_path: str, globs: list[str]) -> bool:
    posix = rel_path.replace("\\", "/").lstrip("./")
    return any(glob_to_regex(g).match(posix) for g in globs)


def parse_workflow_filters(repo: Path) -> list[WorkflowFilter]:
    """Extract pull_request/push paths and paths-ignore filters using stdlib parsing."""
    wf_dir = repo / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []

    filters: list[WorkflowFilter] = []
    for wf in sorted(wf_dir.iterdir()):
        if not wf.is_file() or wf.suffix.lower() not in {".yml", ".yaml"}:
            continue
        lines = wf.read_text(encoding="utf-8", errors="replace").splitlines()
        include_paths: list[str] = []
        ignore_paths: list[str] = []

        in_on = False
        on_indent = 0
        in_trigger = False
        trigger_indent = 0
        active_list: str | None = None
        list_indent = 0

        for raw in lines:
            stripped_comment = re.sub(r"\s+#.*$", "", raw)
            stripped = stripped_comment.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))

            if not in_on:
                if re.match(r"^on\s*:", stripped):
                    in_on = True
                    on_indent = indent
                continue

            if indent <= on_indent:
                break

            if (
                active_list is not None
                and indent > list_indent
                and stripped.startswith("-")
            ):
                item = stripped[1:].strip().strip("'").strip('"')
                if item and active_list == "paths":
                    include_paths.append(item)
                elif item:
                    ignore_paths.append(item)
                continue
            if active_list is not None and indent <= list_indent:
                active_list = None

            if re.match(r"^(?:pull_request|push|pull_request_target)\s*:", stripped):
                in_trigger = True
                trigger_indent = indent
                continue
            if in_trigger and indent <= trigger_indent:
                in_trigger = False

            m_list = (
                re.match(r"^(paths|paths-ignore)\s*:\s*(?:\[(.*)\])?$", stripped)
                if in_trigger and indent > trigger_indent
                else None
            )
            if m_list:
                key = m_list.group(1)
                inline_val = m_list.group(2)
                if inline_val is not None:
                    target = include_paths if key == "paths" else ignore_paths
                    for part in inline_val.split(","):
                        cleaned = part.strip().strip("'").strip('"')
                        if cleaned:
                            target.append(cleaned)
                else:
                    active_list = key
                    list_indent = indent

        if include_paths or ignore_paths:
            filters.append(
                WorkflowFilter(
                    path=str(wf.relative_to(repo)).replace("\\", "/"),
                    include_paths=list(dict.fromkeys(include_paths)),
                    ignore_paths=list(dict.fromkeys(ignore_paths)),
                )
            )

    return filters


def workflow_triggers_for(wf: WorkflowFilter, rel_path: str) -> bool:
    if wf.include_paths and not path_matches_globs(rel_path, wf.include_paths):
        return False
    return not (wf.ignore_paths and path_matches_globs(rel_path, wf.ignore_paths))


def get_changed_files(repo: Path, base_ref: str | None) -> list[str]:
    """Return changed repo-relative paths vs base_ref, or staged+unstaged+untracked locally."""
    if base_ref:
        out = run_git(repo, "diff", "--name-only", f"{base_ref}...HEAD").stdout
    else:
        staged = run_git(repo, "diff", "--cached", "--name-only").stdout
        unstaged = run_git(repo, "diff", "--name-only").stdout
        untracked = run_git(repo, "ls-files", "--others", "--exclude-standard").stdout
        out = f"{staged}\n{unstaged}\n{untracked}"
    return sorted(
        {ln.strip().replace("\\", "/") for ln in out.splitlines() if ln.strip()}
    )


def extract_python_signatures(source: str) -> dict[str, FuncSig]:
    """Parse top-level functions and class methods into callability signatures."""
    tree = ast.parse(source)
    sigs: dict[str, FuncSig] = {}

    def record(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        is_method: bool,
    ) -> None:
        args = node.args
        pos_args = list(args.posonlyargs) + list(args.args)
        if is_method and pos_args and pos_args[0].arg in {"self", "cls"}:
            pos_args = pos_args[1:]
        num_pos = len(pos_args)
        num_defaults = len(args.defaults)
        min_pos = max(0, num_pos - num_defaults)
        max_pos = None if args.vararg else num_pos
        req_kw: set[str] = set()
        all_kw: set[str] = set()
        for kw_arg, kw_def in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            all_kw.add(kw_arg.arg)
            if kw_def is None:
                req_kw.add(kw_arg.arg)
        sigs[qualname] = FuncSig(
            name=qualname,
            min_pos=min_pos,
            max_pos=max_pos,
            required_kwonly=req_kw,
            all_kwonly=all_kw,
            has_varkw=args.kwarg is not None,
            is_method=is_method,
        )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            record(node, node.name, is_method=False)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    record(item, f"{node.name}.{item.name}", is_method=True)

    return sigs


def module_candidates_for_py(rel_path: str) -> set[str]:
    """Convert a Python file path into plausible dotted module names."""
    no_ext = rel_path.removesuffix(".py")
    parts = [p for p in no_ext.replace("\\", "/").split("/") if p]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return set()
    dotted = ".".join(parts)
    cands = {dotted}
    if parts[0] == "src" and len(parts) > 1:
        cands.add(".".join(parts[1:]))
    return cands


def detect_ast_drifts_and_importers(
    repo: Path,
    changed: list[str],
    base_ref: str | None,
    test_files: list[tuple[str, str]],
    test_dirs: tuple[str, ...],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Find removed/breaking Python symbols referenced by tests and map AST importers."""
    ref = base_ref or "HEAD"
    drifts: list[dict[str, Any]] = []
    importers: dict[str, list[str]] = defaultdict(list)

    py_changed = [
        f for f in changed if f.endswith(".py") and not is_test_path(f, test_dirs)
    ]
    if not py_changed:
        return drifts, importers

    # Pre-parse Python test files once for import, patch, and call inspection.
    parsed_tests: list[tuple[str, ast.AST, str]] = []
    for tf, content in test_files:
        if not tf.endswith(".py"):
            continue
        try:
            parsed_tests.append((tf, ast.parse(content, filename=tf), content))
        except SyntaxError:
            continue

    for rel in py_changed:
        mod_cands = module_candidates_for_py(rel)
        linked_tests: list[str] = []
        imported_symbols: dict[str, set[str]] = defaultdict(set)
        for tf, tree, _content in parsed_tests:
            touches_mod = False
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.ImportFrom)
                    and node.module
                    and any(
                        node.module == mc or node.module.startswith(mc + ".")
                        for mc in mod_cands
                    )
                ):
                    touches_mod = True
                    for alias in node.names:
                        if alias.name != "*":
                            imported_symbols[alias.name].add(tf)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in mod_cands:
                            touches_mod = True
            if touches_mod:
                linked_tests.append(tf)
        if linked_tests:
            importers[rel] = sorted(set(linked_tests))

        cur_path = repo / rel
        if not cur_path.is_file():
            continue
        new_src = cur_path.read_text(encoding="utf-8", errors="replace")
        try:
            new_sigs = extract_python_signatures(new_src)
        except SyntaxError as exc:
            drifts.append(
                {
                    "kind": "SYNTAX_ERROR",
                    "source_file": rel,
                    "symbol": rel,
                    "detail": f"line {exc.lineno}: {exc.msg}",
                    "impacted_tests": sorted(set(linked_tests)),
                }
            )
            continue

        old_proc = run_git(repo, "show", f"{ref}:{rel}")
        if old_proc.returncode != 0 or not old_proc.stdout:
            continue
        try:
            old_sigs = extract_python_signatures(old_proc.stdout)
        except SyntaxError:
            continue

        # 1. Removed top-level symbols still imported or patched in tests.
        removed_top = sorted(
            name
            for name, sig in old_sigs.items()
            if not sig.is_method and name not in new_sigs
        )
        for sym in removed_top:
            hitting = set(imported_symbols.get(sym, set()))
            patch_pat = re.compile(
                rf"""(?:patch|setattr)\s*\([^)]*["'][^"']*\b{re.escape(sym)}\b["']"""
            )
            for tf, _, content in parsed_tests:
                if patch_pat.search(content):
                    hitting.add(tf)
            if hitting:
                drifts.append(
                    {
                        "kind": "REMOVED_IMPORT",
                        "source_file": rel,
                        "symbol": sym,
                        "detail": f"Removed symbol '{sym}' is still imported/patched in tests",
                        "impacted_tests": sorted(hitting)[:8],
                    }
                )

        # 2. Breaking signature changes on surviving top-level functions.
        for name, old_sig in old_sigs.items():
            if old_sig.is_method or name not in new_sigs:
                continue
            new_sig = new_sigs[name]
            added_req_kw = sorted(new_sig.required_kwonly - old_sig.required_kwonly)
            narrowed_pos = (
                old_sig.max_pos is None and new_sig.max_pos is not None
            ) or (
                old_sig.max_pos is not None
                and new_sig.max_pos is not None
                and new_sig.max_pos < old_sig.max_pos
            )
            raised_min_pos = new_sig.min_pos > old_sig.min_pos

            if not (raised_min_pos or narrowed_pos or added_req_kw):
                continue

            reasons: list[str] = []
            if raised_min_pos:
                reasons.append(
                    f"min positional args {old_sig.min_pos}->{new_sig.min_pos}"
                )
            if narrowed_pos:
                reasons.append(
                    f"max positional args {old_sig.max_pos}->{new_sig.max_pos}"
                )
            if added_req_kw:
                reasons.append(f"new required keyword-only: {', '.join(added_req_kw)}")

            call_hits: set[str] = set()
            for tf in imported_symbols.get(name, set()):
                for ptf, tree, _ in parsed_tests:
                    if ptf != tf:
                        continue
                    for node in ast.walk(tree):
                        if (
                            isinstance(node, ast.Call)
                            and isinstance(node.func, ast.Name)
                            and node.func.id == name
                        ):
                            call_hits.add(tf)
                            break
            if call_hits:
                drifts.append(
                    {
                        "kind": "SIGNATURE_CHANGE",
                        "source_file": rel,
                        "symbol": name,
                        "detail": "; ".join(reasons),
                        "impacted_tests": sorted(call_hits)[:8],
                    }
                )

    return drifts, importers


def analyze_impact_and_blindspots(
    repo: Path,
    changed: list[str],
    test_dirs: tuple[str, ...],
    test_files: list[tuple[str, str]],
    coupling_map: dict[str, list[tuple[str, float]]],
    importers: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compute impacted tests (TIA) and flag GitHub Actions paths: blindspots."""
    impact_reasons: dict[str, dict[str, Any]] = {}

    def add_impact(tf: str, reason: str, trigger: str) -> None:
        entry = impact_reasons.setdefault(
            tf, {"test_file": tf, "reasons": set(), "triggered_by": set()}
        )
        entry["reasons"].add(reason)
        entry["triggered_by"].add(trigger)

    non_test_changed = [f for f in changed if not is_test_path(f, test_dirs)]

    for rel in changed:
        if is_test_path(rel, test_dirs) and (repo / rel).is_file():
            add_impact(rel, "directly_modified", rel)

    for src in non_test_changed:
        for tf in importers.get(src, ()):
            add_impact(tf, "ast_import", src)
        for tf, ratio in coupling_map.get(src, ()):
            add_impact(tf, f"cochange({ratio:.0%})", src)

        p = Path(src)
        name = p.name
        is_cfg = p.suffix.lower() in CONFIG_EXTS or name in DOCKERFILE_NAMES
        if is_cfg and name.lower() not in GENERIC_CONFIG_BASENAMES and len(name) >= 6:
            pat = re.compile(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])")
            for tf, content in test_files:
                if pat.search(content):
                    add_impact(tf, "config_ref", src)

    impacted_tests = [
        {
            "test_file": item["test_file"],
            "reasons": sorted(item["reasons"]),
            "triggered_by": sorted(item["triggered_by"]),
        }
        for item in sorted(impact_reasons.values(), key=lambda x: x["test_file"])
    ]

    wf_filters = parse_workflow_filters(repo)
    blindspots: list[dict[str, Any]] = []
    seen_bs: set[tuple[str, str, str]] = set()
    for wf in wf_filters:
        for item in impacted_tests:
            tf = item["test_file"]
            if not workflow_triggers_for(wf, tf):
                continue
            for src in item["triggered_by"]:
                if is_test_path(src, test_dirs) or workflow_triggers_for(wf, src):
                    continue
                key = (wf.path, src, tf)
                if key in seen_bs:
                    continue
                seen_bs.add(key)
                blindspots.append(
                    {
                        "workflow": wf.path,
                        "changed_file": src,
                        "coupled_test": tf,
                        "reasons": item["reasons"],
                        "detail": (
                            f"'{wf.path}' triggers for coupled test '{tf}' but skips "
                            f"changed file '{src}' due to paths/paths-ignore filters."
                        ),
                    }
                )

    return impacted_tests, blindspots


def compute_baseline_diff(
    report: dict[str, Any], baseline_path: Path
) -> dict[str, Any]:
    """Compare current JSON report against a saved baseline JSON snapshot."""
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))

    def gap_keys(doc: dict[str, Any]) -> set[tuple[str, str]]:
        keys: set[tuple[str, str]] = set()
        for fam in doc.get("families", []):
            fname = fam.get("family", "")
            for tok in fam.get("tokens", []):
                if tok.get("status") == "GAP":
                    keys.add((fname, tok.get("token", "")))
        return keys

    def stale_keys(doc: dict[str, Any]) -> set[tuple[str, str, str]]:
        keys: set[tuple[str, str, str]] = set()
        for fam in doc.get("families", []):
            fname = fam.get("family", "")
            for sr in fam.get("stale_references", []):
                tok = sr.get("token", "")
                for rel in sr.get("files", []):
                    keys.add((fname, tok, rel))
        return keys

    def drift_keys(doc: dict[str, Any]) -> set[tuple[str, str]]:
        return {
            (d.get("source_file", ""), d.get("test_file", ""))
            for d in doc.get("drift_alerts", [])
        }

    old_gaps, cur_gaps = gap_keys(baseline), gap_keys(report)
    old_stale, cur_stale = stale_keys(baseline), stale_keys(report)
    old_drifts, cur_drifts = drift_keys(baseline), drift_keys(report)

    stale_reduction_pct: float | None = None
    if old_stale:
        stale_reduction_pct = round(
            ((len(old_stale) - len(cur_stale)) / len(old_stale)) * 100, 1
        )

    return {
        "baseline_file": str(baseline_path),
        "resolved_gaps": [f"{f}:{t}" for f, t in sorted(old_gaps - cur_gaps)],
        "new_gaps": [f"{f}:{t}" for f, t in sorted(cur_gaps - old_gaps)],
        "resolved_stale": [
            f"{f}:{t} -> {r}" for f, t, r in sorted(old_stale - cur_stale)
        ],
        "new_stale": [f"{f}:{t} -> {r}" for f, t, r in sorted(cur_stale - old_stale)],
        "stale_reduction_pct": stale_reduction_pct,
        "resolved_drift_alerts": [
            f"{s} <-> {t}" for s, t in sorted(old_drifts - cur_drifts)
        ],
        "new_drift_alerts": [
            f"{s} <-> {t}" for s, t in sorted(cur_drifts - old_drifts)
        ],
    }


def build_report(
    repo: Path,
    limit: int,
    commit_range: str | None,
    drift_limit: int,
    min_coupling: float,
    min_fixes_after: int,
    test_dirs: tuple[str, ...],
    max_tokens: int,
    family_filter: str | None,
    base_ref: str | None,
    include_working_diff: bool,
) -> dict[str, Any]:
    log_args = ["log", "--no-merges"]
    log_args.append(commit_range if commit_range else f"-n{limit}")
    log_args.append("--format=%h%x1f%ct%x1f%s")

    raw_log = run_git(repo, *log_args).stdout
    families: dict[str, FamilyBucket] = defaultdict(FamilyBucket)
    fix_commits_count = 0
    no_test_commits_count = 0

    for entry in raw_log.splitlines():
        parts = entry.split("\x1f", 2)
        if len(parts) != 3:
            continue
        sha, _ts_str, subject = parts
        if not FIX_RE.match(subject):
            continue

        files_out = run_git(repo, "show", "--name-only", "--format=", sha).stdout
        files = [
            f.replace("\\", "/")
            for f in files_out.splitlines()
            if f and not should_skip_file(Path(f))
        ]
        family = detect_family(subject, files)
        if family_filter and family != family_filter.lower():
            continue

        fix_commits_count += 1
        non_test_files = [f for f in files if not is_test_path(f, test_dirs)]
        touched_test = any(is_test_path(f, test_dirs) for f in files)
        if non_test_files and not touched_test:
            no_test_commits_count += 1

        diff_text = (
            run_git(repo, "show", "--format=", sha, "--", *non_test_files).stdout
            if non_test_files
            else ""
        )
        tok_counts, tok_ops, removed_toks = extract_diff_tokens(diff_text)

        bucket = families[family]
        label = f"{sha} {subject}"
        bucket.commits.append(label)
        if non_test_files and not touched_test:
            bucket.untested_commits.append(label)
        bucket.tokens.update(tok_counts)
        for tok, ops in tok_ops.items():
            bucket.token_ops[tok].update(ops)
        bucket.removed.update(removed_toks)
        for tok in removed_toks:
            bucket.removed_files[tok].update(non_test_files)
        bucket.touched_tests += int(touched_test)

    test_files = collect_test_files(repo, test_dirs)
    num_test_files = len(test_files)

    has_removals = any(bucket.removed for bucket in families.values())
    source_corpus = (
        collect_current_source_corpus(repo, test_dirs) if has_removals else ""
    )

    report_families: list[dict[str, Any]] = []
    total_tokens_count = 0
    gap_tokens_count = 0
    stale_count = 0
    stale_assertion_count = 0
    negative_guards_count = 0

    for family, bucket in sorted(
        families.items(), key=lambda kv: (-len(kv[1].commits), kv[0])
    ):
        top_tokens = sorted(
            bucket.tokens.items(),
            key=lambda kv: (not ENV_CONST_RE.fullmatch(kv[0]), -kv[1], kv[0]),
        )[: max_tokens * 2]

        token_checks: list[dict[str, Any]] = []
        for tok, freq in top_tokens:
            pat = re.compile(rf"\b{re.escape(tok)}\b")
            hits = [rel for rel, content in test_files if pat.search(content)]
            # Skip ubiquitous background symbols (>25% of tests) from focused coverage checks.
            if num_test_files >= 8 and (len(hits) / num_test_files) > 0.25:
                continue
            status = "OK" if hits else "GAP"
            token_checks.append(
                {
                    "token": tok,
                    "diff_hits": freq,
                    "ops": sorted(bucket.token_ops.get(tok, set())),
                    "test_files_count": len(hits),
                    "status": status,
                    "sample_files": hits[:3],
                }
            )
            if len(token_checks) >= max_tokens:
                break

        total_tokens_count += len(token_checks)
        gap_tokens_count += sum(1 for item in token_checks if item["status"] == "GAP")

        stale_refs: list[dict[str, Any]] = []
        negative_guards: list[dict[str, Any]] = []
        for tok in sorted(bucket.removed):
            if len(tok) < 8:
                continue
            pat = re.compile(rf"\b{re.escape(tok)}\b")
            if source_corpus and pat.search(source_corpus):
                continue
            matches_detail: list[dict[str, Any]] = []
            for rel, content in test_files:
                if not pat.search(content):
                    continue
                ctx, line_no = classify_reference_context(content, pat)
                matches_detail.append({"file": rel, "context": ctx, "line": line_no})
            if not matches_detail:
                continue

            active_matches = [
                m for m in matches_detail if m["context"] != "negative_guard"
            ]
            target_files = sorted(bucket.removed_files.get(tok, set()))[:3]

            if not active_matches:
                guard_files = [m["file"] for m in matches_detail[:5]]
                negative_guards.append(
                    {
                        "token": tok,
                        "context": "negative_guard",
                        "files": guard_files,
                        "matches": matches_detail[:5],
                        "target_files": target_files,
                    }
                )
                continue

            active_matches.sort(key=lambda m: (m["context"] != "assertion", m["file"]))
            best_ctx = active_matches[0]["context"]
            stale_files = [m["file"] for m in active_matches[:5]]
            touch_map = git_last_touch_map(
                repo, set(stale_files[:1]) | set(target_files[:1])
            )
            stale_refs.append(
                {
                    "token": tok,
                    "context": best_ctx,
                    "files": stale_files,
                    "matches": active_matches[:5],
                    "target_files": target_files,
                    "target_last_date": epoch_to_iso_date(
                        touch_map.get(target_files[0], 0) if target_files else 0
                    ),
                    "test_last_date": epoch_to_iso_date(
                        touch_map.get(stale_files[0], 0)
                    ),
                }
            )

        stale_refs.sort(key=lambda s: (s["context"] != "assertion", s["token"]))
        stale_count += len(stale_refs)
        stale_assertion_count += sum(
            1 for s in stale_refs if s["context"] == "assertion"
        )
        negative_guards_count += len(negative_guards)

        report_families.append(
            {
                "family": family,
                "fix_count": len(bucket.commits),
                "touched_tests": bucket.touched_tests,
                "commits": bucket.commits,
                "untested_commits": bucket.untested_commits,
                "tokens": token_checks,
                "stale_references": stale_refs,
                "negative_guards": negative_guards,
            }
        )

    drift_alerts, coupling_map = analyze_cochange_and_drift(
        repo=repo,
        test_dirs=test_dirs,
        drift_limit=drift_limit,
        min_coupling=min_coupling,
        min_fixes_after=min_fixes_after,
    )

    changed_files: list[str] = []
    ast_drifts: list[dict[str, Any]] = []
    impacted_tests: list[dict[str, Any]] = []
    workflow_blindspots: list[dict[str, Any]] = []

    if base_ref or include_working_diff:
        changed_files = get_changed_files(repo, base_ref)
        ast_drifts, importers = detect_ast_drifts_and_importers(
            repo=repo,
            changed=changed_files,
            base_ref=base_ref,
            test_files=test_files,
            test_dirs=test_dirs,
        )
        impacted_tests, workflow_blindspots = analyze_impact_and_blindspots(
            repo=repo,
            changed=changed_files,
            test_dirs=test_dirs,
            test_files=test_files,
            coupling_map=coupling_map,
            importers=importers,
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "meta": {
            "repo": str(repo),
            "commit_limit": limit,
            "commit_range": commit_range,
            "drift_limit": drift_limit,
            "min_coupling": min_coupling,
            "min_fixes_after": min_fixes_after,
            "base_ref": base_ref,
            "changed_files_count": len(changed_files),
            "test_dirs_scanned": [d for d in test_dirs if (repo / d).exists()],
            "test_files_loaded": num_test_files,
            "generated_at_utc": dt.datetime.now(tz=dt.UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        },
        "summary": {
            "families_count": len(report_families),
            "fix_commits_count": fix_commits_count,
            "no_test_commits_count": no_test_commits_count,
            "no_test_ratio": (
                round(no_test_commits_count / fix_commits_count, 3)
                if fix_commits_count
                else 0.0
            ),
            "total_tokens_count": total_tokens_count,
            "gap_tokens_count": gap_tokens_count,
            "gap_ratio": (
                round(gap_tokens_count / total_tokens_count, 3)
                if total_tokens_count
                else 0.0
            ),
            "stale_count": stale_count,
            "stale_assertion_count": stale_assertion_count,
            "negative_guards_count": negative_guards_count,
            "drift_alerts_count": len(drift_alerts),
            "ast_drifts_count": len(ast_drifts),
            "blindspots_count": len(workflow_blindspots),
            "impacted_tests_count": len(impacted_tests),
        },
        "families": report_families,
        "drift_alerts": drift_alerts,
        "ast_drifts": ast_drifts,
        "workflow_blindspots": workflow_blindspots,
        "impacted_tests": impacted_tests,
    }


def render_text(report: dict[str, Any], print_pytest_cmd: bool) -> None:
    meta = report["meta"]
    summary = report["summary"]
    scope_desc = (
        meta["commit_range"] or f"last {meta['commit_limit']} non-merge commits"
    )
    print(
        f"Scanned {scope_desc} in {meta['repo']} | test files: {meta['test_files_loaded']} "
        f"({', '.join(meta['test_dirs_scanned']) or 'none found'})"
    )
    print(
        f"Summary: families={summary['families_count']} fixes={summary['fix_commits_count']} "
        f"no_test={summary['no_test_commits_count']} "
        f"gaps={summary['gap_tokens_count']}/{summary['total_tokens_count']} "
        f"stale={summary['stale_count']} (assertion={summary['stale_assertion_count']}) neg_guards={summary['negative_guards_count']} "
        f"drift_alerts={summary['drift_alerts_count']} "
        f"blindspots={summary['blindspots_count']} ast_drifts={summary['ast_drifts_count']}"
    )

    if report["workflow_blindspots"]:
        print("\n=== Workflow paths: Blindspots ===")
        for bs in report["workflow_blindspots"]:
            print(
                f"  [BLINDSPOT] {bs['workflow']}: skips '{bs['changed_file']}' "
                f"but triggers for coupled test '{bs['coupled_test']}'"
            )

    if report["ast_drifts"]:
        print("\n=== AST Import & Signature Drift ===")
        for ad in report["ast_drifts"]:
            print(
                f"  [{ad['kind']}] {ad['source_file']} :: {ad['symbol']} — {ad['detail']} "
                f"-> {', '.join(ad['impacted_tests'])}"
            )

    if report["drift_alerts"]:
        print("\n=== Co-Change Temporal Drift (Hotspots) ===")
        for da in report["drift_alerts"][:10]:
            print(
                f"  [DRIFT score={da['drift_score']}] {da['source_file']} <-> {da['test_file']} | "
                f"coupling={da['coupling_ratio']:.0%} ({da['cochanges']}/{da['source_commits']}) | "
                f"fixes_since_test={da['fixes_since_test']} "
                f"(test={da['test_last_date']}, src={da['source_last_date']}, stale_days={da.get('stale_days', 0)}d, "
                f"assert_delta={da['window_assertion_delta']:+d})"
            )

    if report["impacted_tests"]:
        print("\n=== Targeted Test Impact (TIA) ===")
        for item in report["impacted_tests"]:
            reasons = ", ".join(item["reasons"])
            print(f"  * {item['test_file']} [{reasons}]")
        if print_pytest_cmd:
            py_tests = [
                it["test_file"]
                for it in report["impacted_tests"]
                if it["test_file"].endswith(".py")
            ]
            if py_tests:
                print(f"\nSuggested command: pytest {' '.join(py_tests)}")

    if not report["families"]:
        print("\nNo matching fix/hotfix/revert commits found in range.")
        return

    for fam in report["families"]:
        print(
            f"\n=== Family: {fam['family']} "
            f"({fam['fix_count']} fix(es), {fam['touched_tests']} touched tests) ==="
        )
        for commit in fam["commits"][:5]:
            marker = " [NO_TEST]" if commit in fam["untested_commits"] else ""
            print(f"  - {commit}{marker}")
        if len(fam["commits"]) > 5:
            print(f"  ... (+{len(fam['commits']) - 5} more)")

        for item in fam["tokens"]:
            tag = item["status"]
            ops = "/".join(item["ops"])
            print(
                f"  [{tag:3}] {item['token']:<32} ({ops:<8}) -> {item['test_files_count']} file(s)"
            )

        if fam["stale_references"]:
            print(
                "  [STALE?] Removed from non-test code but still referenced in tests:"
            )
            for stale in fam["stale_references"][:5]:
                ctx_tag = "ASSERTION" if stale["context"] == "assertion" else "REF"
                dates = ""
                if stale["target_last_date"] or stale["test_last_date"]:
                    dates = (
                        f" [src={stale['target_last_date'] or '?'}, "
                        f"test={stale['test_last_date'] or '?'}]"
                    )
                print(
                    f"    ! [{ctx_tag}] {stale['token']} -> {', '.join(stale['files'])}{dates}"
                )

        if fam.get("negative_guards"):
            print(
                "  [NEG_GUARD] Verified negative assertions (removed values kept absent):"
            )
            for ng in fam["negative_guards"][:5]:
                print(f"    ok [NEG_GUARD] {ng['token']} -> {', '.join(ng['files'])}")

    if "baseline_diff" in report:
        bd = report["baseline_diff"]
        pct_val = bd["stale_reduction_pct"]
        pct = f"{pct_val:+.1f}%" if pct_val is not None else "n/a"
        print("\n=== Baseline Comparison ===")
        print(
            f"  resolved_gaps={len(bd['resolved_gaps'])} new_gaps={len(bd['new_gaps'])} "
            f"resolved_stale={len(bd['resolved_stale'])} new_stale={len(bd['new_stale'])} "
            f"stale_reduction={pct}"
        )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Audit fix regressions, co-change temporal test drift, workflow paths: blindspots, "
            "and AST import/signature drift to prevent GitHub Actions build failures."
        )
    )
    parser.add_argument(
        "repo_path",
        nargs="?",
        default=".",
        help="Path to target Git repository (default: .)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=40,
        help="Recent non-merge commits for failure-family clustering (default: 40)",
    )
    parser.add_argument(
        "--range",
        dest="commit_range",
        default=None,
        help="Git revision range for family audit (e.g., v1.0..HEAD)",
    )
    parser.add_argument(
        "--drift-limit",
        type=int,
        default=200,
        help="Commit lookback window for co-change temporal drift analysis (default: 200)",
    )
    parser.add_argument(
        "--min-coupling",
        type=float,
        default=0.35,
        help="Minimum source->test co-change ratio for drift/TIA (default: 0.35)",
    )
    parser.add_argument(
        "--min-fixes-after",
        type=int,
        default=2,
        help="Minimum fix commits on source after test last commit to flag drift (default: 2)",
    )
    parser.add_argument(
        "--test-dirs",
        default=",".join(DEFAULT_TEST_DIRS),
        help="Comma-separated test directories relative to repo_path",
    )
    parser.add_argument(
        "--family", default=None, help="Inspect only a single failure family name"
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=10,
        help="Max extracted tokens displayed per family (default: 10)",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Git base ref for PR/CI diff checks (blindspots, AST drift, TIA)",
    )
    parser.add_argument(
        "--check-diff",
        action="store_true",
        help="Inspect local working tree diff (staged, unstaged, untracked) for blindspots/TIA",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Compare current results against a previously saved --json baseline file",
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit structured v2.0 JSON output"
    )
    parser.add_argument(
        "--print-pytest-cmd",
        action="store_true",
        help="Print a ready-to-run pytest command for impacted Python tests",
    )
    parser.add_argument(
        "--fail-on-stale",
        action="store_true",
        help="Exit 1 if any [STALE?] reference is detected",
    )
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Exit 1 if any co-change temporal drift alert is detected",
    )
    parser.add_argument(
        "--fail-on-blindspot",
        action="store_true",
        help="Exit 1 if any workflow paths: blindspot or REMOVED_IMPORT AST drift is detected",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if (
        args.limit < 1
        or args.max_tokens < 1
        or args.drift_limit < 1
        or args.min_fixes_after < 1
        or not (0.0 < args.min_coupling <= 1.0)
    ):
        print(
            "Error: numeric limits must be positive and --min-coupling must be in (0, 1].",
            file=sys.stderr,
        )
        return 64

    repo = Path(args.repo_path).resolve()
    check = run_git(repo, "rev-parse", "--is-inside-work-tree")
    if check.returncode != 0 or check.stdout.strip() != "true":
        print(f"Error: '{repo}' is not a Git repository.", file=sys.stderr)
        return 64

    test_dirs = tuple(
        d.strip().strip("/") for d in args.test_dirs.split(",") if d.strip()
    )
    report = build_report(
        repo=repo,
        limit=args.limit,
        commit_range=args.commit_range,
        drift_limit=args.drift_limit,
        min_coupling=args.min_coupling,
        min_fixes_after=args.min_fixes_after,
        test_dirs=test_dirs,
        max_tokens=args.max_tokens,
        family_filter=args.family,
        base_ref=args.base_ref,
        include_working_diff=args.check_diff,
    )

    if args.baseline:
        baseline_path = Path(args.baseline)
        if not baseline_path.is_file():
            print(f"Error: baseline file '{baseline_path}' not found.", file=sys.stderr)
            return 64
        report["baseline_diff"] = compute_baseline_diff(report, baseline_path)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        render_text(report, print_pytest_cmd=args.print_pytest_cmd)

    summary = report["summary"]
    has_removed_import = any(
        d["kind"] == "REMOVED_IMPORT" for d in report["ast_drifts"]
    )
    if args.fail_on_stale and summary["stale_count"] > 0:
        return 1
    if args.fail_on_drift and summary["drift_alerts_count"] > 0:
        return 1
    if args.fail_on_blindspot and (
        summary["blindspots_count"] > 0 or has_removed_import
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
