---
name: worktree-scope-hygiene
description: Enforce strict git worktree scope, ASCII code hygiene, PreToolUse test/hook protection guards (`./hooks/protect_tests.py`), and clean git diffs before finishing multi-file edits or commits.
---

# Worktree, Multi-File & Guardrail Hygiene

1. **Verify Active Branch & Keep Edits Scoped:**
   - Confirm `pwd` and `git branch --show-current` before editing; never modify the default branch directly during feature work.
   - Touch only task-required files; leave unrelated modified/untracked files alone and never stage `venv` symlinks (`git reset HEAD -- venv`).
2. **Respect Protected Paths & Encoding Hygiene:**
   - Never modify existing assertions in `tests/` or hook, configuration, and verification files (`./hooks/`, `./config/`, `./scripts/`) unless explicitly authorized by the repository's test-edit guard (`./hooks/protect_tests.py`); add new regression tests instead.
   - Use plain ASCII spaces and indentation in Python files (never non-breaking spaces or smart quotes).
3. **Pre-Report Verification:**
   - Run `./.venv/bin/python -m compileall -q <touched_files>`.
   - Revert unintended side-effect diffs in unrelated files unless requested.
   - Run `git status --short`, `git diff --stat`, and `git diff --check` before summarizing changes.
