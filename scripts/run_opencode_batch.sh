#!/usr/bin/env bash
# =============================================================================
# run_opencode_batch.sh
# Parallel launcher for opencode background agents across the local host and a
# container runtime (dev-container), enforcing pre-flight warm-up, detached stdin,
# explicit PATH, concurrency capping, per-agent timeouts, fail-closed status
# parsing, crash detection, and NEEDS_HITM escalation.
#
# Usage:
#   ./scripts/run_opencode_batch.sh [--dry-run] [manifest_file]
#
# Environment overrides:
#   MAX_PARALLEL       Maximum concurrent agents (default: 5)
#   CONTAINER_CMD      Container enter command (required unless --dry-run)
#   CONTAINER_NAME     Container name (default: dev-container)
#   OPENCODE_BIN_DIR   Path to opencode binary inside container
#                      (default: ${HOME}/.opencode/bin)
#   OUT_ROOT           Parent directory for timestamped run logs
#                      (default: /tmp/opencode-runs)
#   AGENT_TIMEOUT_SEC  Per-agent wall-clock timeout in seconds (default: 600)
#
# Manifest format (one agent per line; blank lines and '#' comments ignored):
#   NAME|AGENT_TYPE|MODEL|WORKDIR|PROMPT_FILE
#
# Exit codes:
#   0  All agents completed with STATUS: GREEN (or dry-run succeeded)
#   1  At least one agent failed, crashed, timed out, or lacked STATUS: GREEN
#   2  At least one agent requested NEEDS_HITM (takes precedence in exit code)
#   64 Invalid CLI arguments, missing host dependency, or invalid manifest
# =============================================================================

set -euo pipefail

DRY_RUN=0
MANIFEST_FILE=""

print_usage() {
  cat <<'EOF'
Usage: run_opencode_batch.sh [--dry-run] [manifest_file]

Options:
  --dry-run   Validate host environment, manifest entries, workdirs, and prompt
              files without launching containers or opencode agents.
  -h, --help  Show this help message and exit.
EOF
}

# Parse CLI flags and optional manifest path.
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "Error: Unknown option '$1'." >&2
      print_usage >&2
      exit 64
      ;;
    *)
      if [[ -n "$MANIFEST_FILE" ]]; then
        echo "Error: Expected at most one manifest file argument." >&2
        exit 64
      fi
      MANIFEST_FILE="$1"
      shift
      ;;
  esac
done

MAX_PARALLEL="${MAX_PARALLEL:-5}"
CONTAINER_CMD="${CONTAINER_CMD:-}"
CONTAINER_NAME="${CONTAINER_NAME:-dev-container}"
OPENCODE_BIN_DIR="${OPENCODE_BIN_DIR:-${HOME}/.opencode/bin}"
OUT_ROOT="${OUT_ROOT:-/tmp/opencode-runs}"
AGENT_TIMEOUT_SEC="${AGENT_TIMEOUT_SEC:-600}"

if ! [[ "$MAX_PARALLEL" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: MAX_PARALLEL must be a positive integer (got '$MAX_PARALLEL')." >&2
  exit 64
fi

if ! [[ "$AGENT_TIMEOUT_SEC" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: AGENT_TIMEOUT_SEC must be a positive integer (got '$AGENT_TIMEOUT_SEC')." >&2
  exit 64
fi

# Fail fast when a non-dry-run batch lacks a usable container entry command.
if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ -z "$CONTAINER_CMD" ]]; then
    echo "Error: CONTAINER_CMD is not set. Export the container entry command before running a batch." >&2
    exit 64
  fi
  if ! command -v "$CONTAINER_CMD" >/dev/null 2>&1; then
    echo "Error: Container command '$CONTAINER_CMD' not found. Run this script from the host, not inside a container." >&2
    exit 64
  fi
fi

# Default 5-agent layout (customize directly or pass a manifest file as $1).
# Writers must each use an isolated git worktree to prevent file/index conflicts.
DEFAULT_AGENTS=(
  "task1_plan|plan|opencode-go/planner-model|/workspace/example-app|/tmp/opencode-prompts/task1_plan.md"
  "task2_sec|build|opencode-go/fast-model|/workspace/example-app-wt-security|/tmp/opencode-prompts/task2_sec.md"
  "task3_core|build|opencode-go/fast-model|/workspace/example-app-wt-core|/tmp/opencode-prompts/task3_core.md"
  "task4_ui|build|opencode-go/fast-model|/workspace/example-app-wt-frontend|/tmp/opencode-prompts/task4_ui.md"
  "task5_verify|general|opencode-go/small-model|/workspace/example-app|/tmp/opencode-prompts/task5_verify.md"
)

AGENTS=()
if [[ -n "$MANIFEST_FILE" ]]; then
  if [[ ! -r "$MANIFEST_FILE" ]]; then
    echo "Error: Manifest file '$MANIFEST_FILE' does not exist or is not readable." >&2
    exit 64
  fi
  while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
    # Strip trailing carriage return (CRLF safety) and leading/trailing spaces.
    line="${raw_line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    AGENTS+=("$line")
  done < "$MANIFEST_FILE"
else
  AGENTS=("${DEFAULT_AGENTS[@]}")
fi

if [[ "${#AGENTS[@]}" -eq 0 ]]; then
  echo "Error: No agent entries found to execute." >&2
  exit 64
fi

# Validate every entry upfront before spawning any background processes.
declare -A SEEN_NAMES=()
declare -A AGENT_LOGS=()
declare -A EXIT_CODES=()
declare -a AGENT_NAMES=()
declare -a VALID_ENTRIES=()

for entry in "${AGENTS[@]}"; do
  IFS='|' read -r name agent_type model workdir prompt_file extra <<< "$entry"
  if [[ -n "${extra:-}" || -z "${name:-}" || -z "${agent_type:-}" || -z "${model:-}" || -z "${workdir:-}" || -z "${prompt_file:-}" ]]; then
    echo "Error: Malformed entry (expected 5 pipe-delimited fields): $entry" >&2
    exit 64
  fi
  if ! [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "Error: Invalid agent name '$name' (allowed: letters, digits, ., _, -)." >&2
    exit 64
  fi
  if [[ -n "${SEEN_NAMES[$name]:-}" ]]; then
    echo "Error: Duplicate agent name '$name' in batch." >&2
    exit 64
  fi
  if [[ ! -d "$workdir" ]]; then
    echo "Error: Workdir does not exist for '$name': $workdir" >&2
    exit 64
  fi
  if [[ ! -r "$prompt_file" || ! -s "$prompt_file" ]]; then
    echo "Error: Prompt file missing, unreadable, or empty for '$name': $prompt_file" >&2
    exit 64
  fi
  # Enforce subscription/free model prefixes to prevent accidental API balance billing.
  if [[ "${ALLOW_BILLED_MODELS:-0}" != "1" && "$model" != opencode-go/* && "$model" != *-free ]]; then
    echo "Error: Model '$model' for '$name' is not under opencode-go/* or *-free (set ALLOW_BILLED_MODELS=1 to override)." >&2
    exit 64
  fi
  # Remind or hard-block when using models outside the cost-efficient default allowlist.
  case "$model" in
    opencode-go/fast-model|opencode-go/small-model|*-free)
      ;;
    *)
      if [[ "${STRICT_CHEAP_MODELS:-0}" == "1" ]]; then
        echo "Error: Model '$model' for '$name' is outside the cheap allowlist (unset STRICT_CHEAP_MODELS=1 to allow escalation)." >&2
        exit 64
      else
        echo "Warning: '$name' uses heavy model '$model' (default cheap policy: fast-model / small-model)." >&2
      fi
      ;;
  esac
  SEEN_NAMES["$name"]=1
  AGENT_NAMES+=("$name")
  VALID_ENTRIES+=("$entry")
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry-run OK: ${#VALID_ENTRIES[@]} agent(s) validated (MAX_PARALLEL=$MAX_PARALLEL, TIMEOUT=${AGENT_TIMEOUT_SEC}s, CONTAINER=$CONTAINER_NAME)."
  for entry in "${VALID_ENTRIES[@]}"; do
    IFS='|' read -r name agent_type model workdir prompt_file <<< "$entry"
    echo "  - $name | agent=$agent_type | model=$model | dir=$workdir | prompt=$prompt_file"
  done
  exit 0
fi

# Pre-flight: warm up the target container once before spawning parallel agents
# to prevent concurrent container-init race conditions and garbled logs.
echo "Warming up container '${CONTAINER_NAME}'..."
if ! timeout --kill-after=10 90 "$CONTAINER_CMD" enter "$CONTAINER_NAME" -- bash -lc '
  set -euo pipefail
  export PATH="$1:$PATH"
  command -v opencode >/dev/null 2>&1 || { echo "Error: opencode not found in PATH ($PATH)" >&2; exit 127; }
' _ "$OPENCODE_BIN_DIR" < /dev/null; then
  echo "Error: Failed to initialize container '${CONTAINER_NAME}' or locate 'opencode'." >&2
  exit 1
fi

OUT_DIR="${OUT_ROOT}/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT_DIR"

declare -A PID_TO_NAME=()
declare -a ACTIVE_PIDS=()

# Terminate still-running background jobs if the operator interrupts the batch.
cleanup_on_signal() {
  echo "" >&2
  echo "Interrupted: terminating active background agents..." >&2
  for pid in "${ACTIVE_PIDS[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  exit 130
}
trap cleanup_on_signal INT TERM

# Reap finished PIDs and store exact exit codes without triggering set -e.
reap_finished() {
  local -a still_active=()
  local pid name rc
  for pid in "${ACTIVE_PIDS[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
      still_active+=("$pid")
    else
      rc=0
      wait "$pid" || rc=$?
      name="${PID_TO_NAME[$pid]}"
      EXIT_CODES["$name"]="$rc"
    fi
  done
  ACTIVE_PIDS=("${still_active[@]}")
}

echo "Starting ${#VALID_ENTRIES[@]} agent(s) with MAX_PARALLEL=${MAX_PARALLEL}, TIMEOUT=${AGENT_TIMEOUT_SEC}s."
echo "Run logs: ${OUT_DIR}"

for entry in "${VALID_ENTRIES[@]}"; do
  IFS='|' read -r name agent_type model workdir prompt_file <<< "$entry"

  # Wait until a concurrency slot opens.
  while [[ "${#ACTIVE_PIDS[@]}" -ge "$MAX_PARALLEL" ]]; do
    sleep 1
    reap_finished
  done

  log_file="${OUT_DIR}/${name}.log"
  AGENT_LOGS["$name"]="$log_file"

  # Pass arguments positionally into a single-quoted container script so prompts,
  # paths, and container $PATH are never prematurely expanded on the host.
  # Redirect stdin from /dev/null to prevent background jobs from entering Stopped.
  timeout --kill-after=15 "$AGENT_TIMEOUT_SEC" \
    "$CONTAINER_CMD" enter "$CONTAINER_NAME" -- bash -lc '
    set -euo pipefail
    export PATH="$1:$PATH"
    workdir="$2"
    agent_type="$3"
    model="$4"
    prompt_file="$5"

    if [[ ! -d "$workdir" ]]; then
      echo "Error: workdir not accessible inside container: $workdir" >&2
      exit 65
    fi
    if [[ ! -r "$prompt_file" ]]; then
      echo "Error: prompt file not readable inside container: $prompt_file" >&2
      exit 66
    fi
    cd "$workdir"
    prompt="$(< "$prompt_file")"
    exec opencode run --auto --agent "$agent_type" --model "$model" "$prompt"
  ' _ "$OPENCODE_BIN_DIR" "$workdir" "$agent_type" "$model" "$prompt_file" \
    < /dev/null > "$log_file" 2>&1 &

  pid=$!
  PID_TO_NAME["$pid"]="$name"
  ACTIVE_PIDS+=("$pid")
  echo "Spawned [$name] (PID=$pid) -> $log_file"
done

# Wait for all remaining agents and record their exact exit codes.
echo "Waiting for remaining agent(s) to finish..."
while [[ "${#ACTIVE_PIDS[@]}" -gt 0 ]]; do
  sleep 1
  reap_finished
done

# Remove signal trap before emitting final report.
trap - INT TERM

# Parse outcomes without a pipeline subshell so HAS_FAILED and HAS_HITM persist.
HAS_FAILED=0
HAS_HITM=0
SUMMARY_FILE="${OUT_DIR}/summary.txt"

{
  echo "============================ BATCH EXECUTION SUMMARY ============================"
  printf "%-18s | %-4s | %-13s | %-38s | %s\n" "AGENT" "EXIT" "STATUS" "DETAILS / HITM REASON" "LOG FILE"
  echo "---------------------------------------------------------------------------------"

  for name in "${AGENT_NAMES[@]}"; do
    log_file="${AGENT_LOGS[$name]}"
    rc="${EXIT_CODES[$name]:-99}"
    status="FAILED"
    reason="-"
    hitm_line=""

    if [[ ! -s "$log_file" ]]; then
      if [[ "$rc" -eq 124 ]]; then
        status="TIMEOUT"
        reason="Exceeded ${AGENT_TIMEOUT_SEC}s with empty log"
      elif [[ "$rc" -eq 137 ]]; then
        status="KILLED"
        reason="SIGKILL / OOM with empty log (exit 137)"
      else
        status="CRASHED"
        reason="Empty log file (silent crash, exit ${rc})"
      fi
      HAS_FAILED=1
    else
      # Extract real NEEDS_HITM lines (ignore literal prompt placeholders).
      hitm_line="$(grep -E '(^|[[:space:]\*])NEEDS_HITM:[[:space:]]*' "$log_file" \
        | grep -Ev 'NEEDS_HITM:[[:space:]]*<(short )?reason>' \
        | head -n 1 || true)"

      if [[ -n "$hitm_line" ]]; then
        status="NEEDS_HITM"
        reason="$(printf '%s' "$hitm_line" | sed -E 's/.*NEEDS_HITM:[[:space:]]*//; s/\*+$//' | cut -c 1-38)"
        HAS_HITM=1
      elif [[ "$rc" -eq 124 ]]; then
        status="TIMEOUT"
        reason="Exceeded ${AGENT_TIMEOUT_SEC}s (exit 124)"
        HAS_FAILED=1
      elif [[ "$rc" -eq 137 ]]; then
        status="KILLED"
        reason="SIGKILL / OOM or kill-after (exit 137)"
        HAS_FAILED=1
      elif grep -q "Starting container\.\.\." "$log_file" \
        && ! grep -Eq 'STATUS:|FINDINGS_COUNT:' "$log_file" \
        && ! grep -Eq '(plan|build|general)[[:space:]]+·' "$log_file"; then
        status="CONTAINER_ERR"
        reason="Stalled during container init"
        HAS_FAILED=1
      elif [[ "$rc" -ne 0 ]]; then
        status="FAILED"
        last_line="$(grep -v '^[[:space:]]*$' "$log_file" | tail -n 1 | cut -c 1-38 || true)"
        reason="${last_line:-Non-zero exit code}"
        HAS_FAILED=1
      elif grep -Eq '(^|[[:space:]\*])STATUS:[[:space:]]*GREEN([^A-Za-z0-9_]|$)' "$log_file"; then
        status="GREEN"
        reason="Completed with STATUS: GREEN"
      elif grep -Eq '(^|[[:space:]\*])STATUS:[[:space:]]*FAILED([^A-Za-z0-9_]|$)' "$log_file"; then
        status="FAILED"
        reason="Agent reported STATUS: FAILED"
        HAS_FAILED=1
      else
        status="NO_STATUS"
        reason="Exit 0 without explicit STATUS tag"
        HAS_FAILED=1
      fi
    fi

    printf "%-18s | %-4s | %-13s | %-38s | %s\n" "$name" "$rc" "$status" "$reason" "$log_file"
  done

  echo "================================================================================="
} > "$SUMMARY_FILE"

cat "$SUMMARY_FILE"

GLOBAL_EXIT=0
if [[ "$HAS_HITM" -eq 1 ]]; then
  GLOBAL_EXIT=2
elif [[ "$HAS_FAILED" -eq 1 ]]; then
  GLOBAL_EXIT=1
fi

if command -v notify-send >/dev/null 2>&1; then
  if [[ "$GLOBAL_EXIT" -eq 0 ]]; then
    notify-send "OpenCode Batch Complete" "All ${#AGENT_NAMES[@]} agents GREEN. Summary: ${SUMMARY_FILE}" || true
  elif [[ "$GLOBAL_EXIT" -eq 2 ]]; then
    notify-send "OpenCode Batch: NEEDS_HITM" "Human decision required. Summary: ${SUMMARY_FILE}" || true
  else
    notify-send "OpenCode Batch Failed" "One or more agents failed (exit ${GLOBAL_EXIT}). Summary: ${SUMMARY_FILE}" || true
  fi
fi

exit "$GLOBAL_EXIT"