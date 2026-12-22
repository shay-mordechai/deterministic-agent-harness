#!/usr/bin/env python3
"""Cluster recent fix/hotfix/revert commits into failure families and audit test coverage.

Replaces manual keyword grep with deterministic, stdlib-only Git diff analysis:
- Auto-clusters commits by Conventional Commit scope (falling back to top path).
- Extracts high-signal identifiers and UPPER_SNAKE_CASE constants from non-test diffs.
- Scans backend and frontend test directories using full word boundaries (\b),
  skipping binary files, caches, logs, lockfiles, and build artifacts.
- Flags removed symbols absent from current non-test code yet still referenced
  in tests (cross-boundary stale assertions).

Exit codes:
  0  Audit completed (and no stale references when --fail-on-stale is set)
  1  Stale test references detected while --fail-on-stale is enabled
  64 Invalid CLI arguments or target path is not a Git repository
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FIX_RE = re.compile(r"^(?:fix|hotfix|revert)(?:\(([^)]+)\))?!?:(?:\s|$)", re.IGNORECASE)
ENV_CONST_RE = re.compile(r"\b[A-Z][A-Z0-9_]{4,}\b")
IDENT_RE = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]{5,}\b")

# Case-insensitive noise filter for ubiquitous language/framework tokens.
STOP_TOKENS_LOWER = {
    "action",
    "annotations",
    "aftereach",
    "assert",
    "async",
    "await",
    "beforeeach",
    "boolean",
    "border",
    "break",
    "class",
    "classname",
    "client",
    "cls",
    "column",
    "commit",
    "config",
    "const",
    "continue",
    "create",
    "debug",
    "default",
    "delete",
    "describe",
    "detail",
    "details",
    "dict",
    "disabled",
    "document",
    "enabled",
    "error",
    "errors",
    "event",
    "except",
    "expect",
    "export",
    "failed",
    "false",
    "field",
    "fields",
    "finally",
    "fixme",
    "format",
    "function",
    "global",
    "header",
    "headers",
    "height",
    "http",
    "https",
    "import",
    "index",
    "items",
    "json",
    "kwargs",
    "lambda",
    "length",
    "limit",
    "list",
    "localhost",
    "logger",
    "logging",
    "margin",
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
    "object",
    "offset",
    "option",
    "optional",
    "options",
    "padding",
    "params",
    "pathlib",
    "payload",
    "props",
    "pytest",
    "query",
    "raise",
    "reason",
    "request",
    "response",
    "result",
    "results",
    "return",
    "schema",
    "select",
    "self",
    "session",
    "settings",
    "source",
    "state",
    "status",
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
    "true",
    "tuple",
    "typing",
    "unittest",
    "update",
    "utf8",
    "value",
    "values",
    "version",
    "warning",
    "where",
    "while",
    "width",
    "window",
    "yaml",
    "yield",
    "alter",
    "cascade",
    "constraint",
    "execute",
    "exists",
    "foreign",
    "grant",
    "references",
    "revoke",
    "simple",
    "dotall",
    "ignorecase",
    "o_creat",
    "o_excl",
    "o_wronly",
    "depends",
    "useeffect",
    "valueerror",
    "begin",
    "match",
    "abcdefghijklmnopqrstuvwxyz",
    "ascii",
    "round_half_up",
    "__future__",
    "actions",
    "ancestors",
    "append",
    "assuming",
    "backend",
    "checkout",
    "components",
    "connect",
    "current",
    "enforce",
    "filename",
    "filter",
    "inline",
    "leaving",
    "partial",
    "pattern",
    "script",
    "security",
    "status_code",
    "trailing",
    "without",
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


@dataclass
class FamilyBucket:
    commits: list[str] = field(default_factory=list)
    untested_commits: list[str] = field(default_factory=list)
    tokens: Counter[str] = field(default_factory=Counter)
    removed: set[str] = field(default_factory=set)
    touched_tests: int = 0


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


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


def extract_diff_tokens(diff_text: str) -> tuple[Counter[str], set[str]]:
    """Extract high-signal changed tokens and tokens removed in a non-test diff."""
    counts: Counter[str] = Counter()
    removed_only: set[str] = set()
    added: set[str] = set()

    for line in diff_text.splitlines():
        if line.startswith(("+++", "---", "@@")) or not line.startswith(("+", "-")):
            continue
        body = line[1:]
        tokens = set(ENV_CONST_RE.findall(body)) | set(IDENT_RE.findall(body))
        for tok in tokens:
            if (
                tok.lower() in STOP_TOKENS_LOWER
                or tok.startswith("HTTP_")
                or tok == "__future__"
            ):
                continue
            counts[tok] += 1
            if line.startswith("+"):
                added.add(tok)
            else:
                removed_only.add(tok)

    return counts, (removed_only - added)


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
        # Skip large generated assets so scanning stays fast on medium/large repos.
        try:
            if path.stat().st_size > 512_000:
                continue
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(chunks)


def build_report(
    repo: Path,
    limit: int,
    test_dirs: tuple[str, ...],
    max_tokens: int,
    family_filter: str | None,
) -> dict[str, Any]:
    raw_log = run_git(
        repo, "log", "--no-merges", f"-n{limit}", "--format=%h%x1f%s"
    ).stdout
    families: dict[str, FamilyBucket] = defaultdict(FamilyBucket)

    for entry in raw_log.splitlines():
        if "\x1f" not in entry:
            continue
        sha, subject = entry.split("\x1f", 1)
        if not FIX_RE.match(subject):
            continue

        files_out = run_git(repo, "show", "--name-only", "--format=", sha).stdout
        files = [
            f for f in files_out.splitlines() if f and not should_skip_file(Path(f))
        ]
        family = detect_family(subject, files)
        if family_filter and family != family_filter.lower():
            continue

        non_test_files = [f for f in files if not is_test_path(f, test_dirs)]
        touched_test = any(is_test_path(f, test_dirs) for f in files)

        diff_text = (
            run_git(repo, "show", "--format=", sha, "--", *non_test_files).stdout
            if non_test_files
            else ""
        )
        tok_counts, removed_toks = extract_diff_tokens(diff_text)

        bucket = families[family]
        label = f"{sha} {subject}"
        bucket.commits.append(label)
        if non_test_files and not touched_test:
            bucket.untested_commits.append(label)
        bucket.tokens.update(tok_counts)
        bucket.removed.update(removed_toks)
        bucket.touched_tests += int(touched_test)

    test_files = collect_test_files(repo, test_dirs)
    # Load HEAD non-test text only when there is at least one removal candidate.
    has_removals = any(bucket.removed for bucket in families.values())
    source_corpus = (
        collect_current_source_corpus(repo, test_dirs) if has_removals else ""
    )

    report_families: list[dict[str, Any]] = []
    total_stale = 0

    for family, bucket in sorted(
        families.items(), key=lambda kv: (-len(kv[1].commits), kv[0])
    ):
        top_tokens = sorted(
            bucket.tokens.items(),
            key=lambda kv: (not ENV_CONST_RE.fullmatch(kv[0]), -kv[1], kv[0]),
        )[:max_tokens]

        token_checks = []
        for tok, freq in top_tokens:
            pat = re.compile(rf"\b{re.escape(tok)}\b")
            hits = [rel for rel, content in test_files if pat.search(content)]
            token_checks.append(
                {
                    "token": tok,
                    "diff_hits": freq,
                    "test_files_count": len(hits),
                    "status": "OK" if hits else "GAP",
                    "sample_files": hits[:3],
                }
            )

        stale_refs = []
        for tok in sorted(bucket.removed):
            if len(tok) < 8:
                continue
            pat = re.compile(rf"\b{re.escape(tok)}\b")
            # Ignore tokens still present in current non-test code (e.g., moved/re-added).
            if source_corpus and pat.search(source_corpus):
                continue
            matching = [rel for rel, content in test_files if pat.search(content)]
            if matching:
                stale_refs.append({"token": tok, "files": matching[:5]})

        total_stale += len(stale_refs)
        report_families.append(
            {
                "family": family,
                "fix_count": len(bucket.commits),
                "touched_tests": bucket.touched_tests,
                "commits": bucket.commits,
                "untested_commits": bucket.untested_commits,
                "tokens": token_checks,
                "stale_references": stale_refs,
            }
        )

    return {
        "repo": str(repo),
        "commit_limit": limit,
        "test_dirs_scanned": [d for d in test_dirs if (repo / d).exists()],
        "test_files_loaded": len(test_files),
        "families_found": len(report_families),
        "stale_reference_count": total_stale,
        "families": report_families,
    }


def render_text(report: dict[str, Any]) -> None:
    print(
        f"Scanned last {report['commit_limit']} non-merge commits in {report['repo']} "
        f"| test files: {report['test_files_loaded']} "
        f"({', '.join(report['test_dirs_scanned']) or 'none found'})"
    )
    families = report["families"]
    if not families:
        print("No matching fix/hotfix/revert commits found in range.")
        return

    for fam in families:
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
            print(
                f"  [{tag:3}] {item['token']:<32} -> {item['test_files_count']} test file(s)"
            )

        if fam["stale_references"]:
            print(
                "  [STALE?] Removed from non-test code but still referenced in tests:"
            )
            for stale in fam["stale_references"][:5]:
                print(f"    ! {stale['token']} -> {', '.join(stale['files'])}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Cluster recent fix/hotfix/revert commits into failure families, "
            "check test token references with word boundaries, and flag stale assertions."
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
        help="Number of recent non-merge commits to inspect (default: 40)",
    )
    parser.add_argument(
        "--test-dirs",
        default=",".join(DEFAULT_TEST_DIRS),
        help="Comma-separated test directories relative to repo_path",
    )
    parser.add_argument(
        "--family",
        default=None,
        help="Inspect only a single failure family name",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=10,
        help="Max extracted tokens displayed per family (default: 10)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output instead of human-readable text",
    )
    parser.add_argument(
        "--fail-on-stale",
        action="store_true",
        help="Exit with status 1 if any [STALE?] reference is detected",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.limit < 1 or args.max_tokens < 1:
        print(
            "Error: --limit and --max-tokens must be positive integers.",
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
        test_dirs=test_dirs,
        max_tokens=args.max_tokens,
        family_filter=args.family,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        render_text(report)

    if args.fail_on_stale and report["stale_reference_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
