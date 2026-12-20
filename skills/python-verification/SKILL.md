---
name: python-verification
description: Run targeted Python lint/format and unit tests during iteration, and full verification harness before completing a task.
---

1. During active edits, run `./.venv/bin/ruff check` and `./.venv/bin/ruff format --check` only on touched files or directories, and run focused unit tests with `./.venv/bin/pytest <target_test_file>`.
2. Before declaring a task complete, export any test-only environment overrides required by the test suite (such as placeholder service keys and an in-memory database URL), then run the full check:
   ```bash
   ./.venv/bin/ruff format src alembic scripts
   ./.venv/bin/ruff check src tests alembic scripts
   PYTHONPATH=. PATH="$PWD/.venv/bin:$PATH" ./scripts/verify_harness.sh
   ```
