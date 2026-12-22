#!/usr/bin/env bash
# =============================================================================
# audit_fix_gaps.sh
# Scan recent Git history for fix/hotfix/revert commits and cross-check
# whether regression tests exist for custom failure patterns.
#
# Usage:
#   ./scripts/audit_fix_gaps.sh [repo_path] [patterns_regex]
#
# Environment overrides:
#   LOOKBACK_COMMITS    Number of recent commits to inspect (default: 40)
#   TEST_DIRS           Space-separated directories to search
#                       (default: "tests frontend/__tests__ frontend/e2e")
#   REGRESSION_PATTERNS Extended regex of failure keywords to check (optional)
# =============================================================================

set -euo pipefail

REPO_PATH="${1:-.}"
PATTERNS="${2:-${REGRESSION_PATTERNS:-}}"
LOOKBACK_COMMITS="${LOOKBACK_COMMITS:-40}"
TEST_DIRS="${TEST_DIRS:-tests frontend/__tests__ frontend/e2e}"

if ! git -C "$REPO_PATH" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "Error: '$REPO_PATH' is not a Git repository." >&2
  exit 64
fi

echo "=== Recent fix/hotfix/revert commits (last ${LOOKBACK_COMMITS}) ==="
git -C "$REPO_PATH" log --oneline -n "$LOOKBACK_COMMITS" \
  | grep -iE "fix|hotfix|revert|broken|fail|err" \
  || echo "No matching fix commits found."

echo ""
echo "=== Existing workflows & guard scripts ==="
for dir in "$REPO_PATH/.github/workflows" "$REPO_PATH/scripts"; do
  if [[ -d "$dir" ]]; then
    ls -la "$dir"
  fi
done

echo ""
if [[ -n "$PATTERNS" ]]; then
  echo "=== Test coverage check for regression patterns ==="
  found=0
  for d in $TEST_DIRS; do
    if [[ -d "$REPO_PATH/$d" ]]; then
      # Capture text-only matches before truncating to avoid SIGPIPE under pipefail.
      matches="$(grep -rnEI \
        --exclude-dir=__pycache__ \
        --exclude-dir=node_modules \
        --exclude-dir=.next \
        --exclude='*.pyc' \
        --exclude='*.log' \
        "$PATTERNS" "$REPO_PATH/$d" || true)"
      if [[ -n "$matches" ]]; then
        printf '%s\n' "$matches" | head -n 40
        found=1
      fi
    fi
  done
  if [[ "$found" -eq 0 ]]; then
    echo "Warning: No references matched '${PATTERNS}' in: ${TEST_DIRS}"
  fi
else
  echo "Tip: Pass a regex as \$2 or set REGRESSION_PATTERNS to verify test coverage."
fi
