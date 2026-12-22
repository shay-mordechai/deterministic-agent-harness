# Deterministic Agent Harness

A small, dependency-light harness for coding agents. It turns the rules that agents are
*asked* to follow into rules the runtime *enforces*, and it measures whether those rules
actually reduce wasted tool calls.

## Overview

Coding agents are usually steered with prompts: "don't edit the tests", "don't read `.env`",
"stop retrying the same failing command". Prompt-only rules are probabilistic. They work
most of the time, degrade over long sessions, and leave no record when they fail.

This project takes a different approach:

- **Deterministic hooks.** Pre- and post-tool-use hooks inspect every tool call and block or
  flag the ones that violate policy (secret access, test tampering, CI edits, destructive
  commands, retry loops). The decision is made by code, not by the model's compliance.
- **Telemetry and audits.** Read-only audit scripts aggregate agent session logs into
  privacy-safe metrics (tool failure rate, error categories, retry loops, token bloat), so
  harness changes can be judged by data instead of impressions.
- **Batch orchestration.** A launcher runs several agents in parallel with timeouts,
  concurrency caps, fail-closed status parsing, and explicit escalation (`NEEDS_HITM`) when
  a human decision is required.

## Measured Impact

| Metric | Before | After | Change |
|---|---|---|---|
| In-loop tool failures per request | 0.69 | 0.30 | **-56.5%** |
| Environment / import errors | not reported | 0.0% | eliminated |

> **Note on provenance.** These figures were measured by the author on private agent
> telemetry and are reported here as-is. They cannot be reproduced from this repository.
> `examples/sample_session.jsonl` is **synthetic**: it exists to demonstrate the audit output
> format and the classification rules, and it is not the source of the numbers above.

## Repository Layout

```text
deterministic-agent-harness/
├── .gitignore
├── README.md
├── config/
│   └── settings.example.json        # Example PreToolUse / PostToolUse hook wiring
├── examples/
│   └── sample_session.jsonl         # Synthetic session log for demos and tests
├── hooks/
│   ├── guard_ci_and_commands.py     # PreToolUse: CI/CD tampering, hook bypass, destructive commands
│   ├── guard_loop_and_retries.py    # PostToolUse (shell): retry cap, repeated-command loop guard
│   ├── guard_secrets.py             # PreToolUse: blocks access to .env, keys, certs, state files
│   ├── guard_venv_and_timeouts.py   # PreToolUse: .venv hygiene, timeout bounds, anti-loop rules
│   ├── post_edit_py_guard.sh        # PostToolUse (edits): syntax check on edited Python files
│   └── protect_tests.py             # PreToolUse: blocks edits to existing tests and hooks
├── scripts/
│   ├── audit_cli_telemetry.py       # Primary read-only audit of CLI agent telemetry
│   ├── audit_harness_roi.py         # ROI audit: cost/cache breakdown, hook failures, skills
│   ├── audit_vscode_roi.py          # ROI audit for editor session logs and session databases
│   ├── run_opencode_batch.sh        # Parallel launcher for background agents (container-based)
│   └── verify_harness.sh            # Local verification: shell/Python syntax, lint, sample audit
└── skills/
    ├── audit-agent-friction/SKILL.md     # Turn recurring friction into fallback rules
    ├── python-verification/SKILL.md      # Targeted lint/tests during edits, full check before done
    └── worktree-scope-hygiene/SKILL.md   # Keep git worktrees and diffs scoped to the task
```

Generated caches (`__pycache__/`, `.ruff_cache/`) are excluded by `.gitignore` and are not
part of the project.

## Quick Start

Requirements: Python 3 and Bash. [Ruff](https://docs.astral.sh/ruff/) is optional and only
used for lint checks.

```bash
# 1. Run the primary audit against the bundled synthetic session
python3 scripts/audit_cli_telemetry.py examples/sample_session.jsonl

# 2. Run the local verification suite (syntax checks, lint, sample audit)
bash scripts/verify_harness.sh

# 3. Show the batch launcher's usage
bash scripts/run_opencode_batch.sh --help
```

Optional: validate a batch manifest without starting any agents or containers:

```bash
bash scripts/run_opencode_batch.sh --dry-run path/to/manifest.txt
```

Manifest lines use the format `NAME|AGENT_TYPE|MODEL|WORKDIR|PROMPT_FILE`.

## How the Hooks Work

| Hook | Event | Purpose |
|---|---|---|
| `guard_secrets.py` | PreToolUse | Blocks reads, writes, and shell access to secret-bearing files. `.env.example`-style templates are allowed. |
| `protect_tests.py` | PreToolUse | Blocks modifications to existing tests and hooks. New test files are allowed. A supervised edit window can be opened by a human (see Configuration). |
| `guard_ci_and_commands.py` | PreToolUse | Blocks CI/CD workflow tampering, hook bypasses, and destructive commands. |
| `guard_venv_and_timeouts.py` | PreToolUse | Enforces single-`.venv` hygiene, bounded timeouts, and detached `docker compose up`. Not wired in the example config. |
| `post_edit_py_guard.sh` | PostToolUse (edits) | Runs a syntax check on edited Python files. |
| `guard_loop_and_retries.py` | PostToolUse (shell) | Caps consecutive failures and repeated identical commands, and trips a circuit breaker on sandbox errors. |

Hooks are wired through `config/settings.example.json`, which uses commands relative to the
repository root (for example, `python3 ./hooks/guard_secrets.py`). Adapt the matcher names
to the agent runtime you use.

## Configuration

Behavior is controlled through environment variables. Defaults are shown.

| Variable | Default | Used by | Effect |
|---|---|---|---|
| `HARNESS_STATE_DIR` | `.harness` | hooks | Directory for hook state and logs. Relative paths resolve from the repo root. |
| `ALLOW_INFRA_EDIT` | unset | `guard_ci_and_commands.py` | Set to `1` to bypass CI/infra locks. Intended for human-only use. |
| `ALLOW_LOOP_RETRY` | unset | `guard_loop_and_retries.py` | Set to `1` to bypass the retry guard. |
| `ALLOW_TEST_EDIT` | unset | `protect_tests.py` | Set to `1` to allow edits to existing tests for that session. Intended for human-only use. |
| `MAX_PARALLEL` | `5` | `run_opencode_batch.sh` | Maximum concurrent agents. |
| `AGENT_TIMEOUT_SEC` | `600` | `run_opencode_batch.sh` | Per-agent wall-clock timeout. |
| `CONTAINER_CMD` | required for real runs | `run_opencode_batch.sh` | Command used to enter the agent container. |
| `CONTAINER_NAME` | `dev-container` | `run_opencode_batch.sh` | Target container name. |
| `OPENCODE_BIN_DIR` | `$HOME/.opencode/bin` | `run_opencode_batch.sh` | Location of the `opencode` binary inside the container. |
| `OUT_ROOT` | `/tmp/opencode-runs` | `run_opencode_batch.sh` | Parent directory for timestamped run logs. |
| `ALLOW_BILLED_MODELS` | `0` | `run_opencode_batch.sh` | Set to `1` to allow models outside `opencode-go/*` or `*-free`. |
| `STRICT_CHEAP_MODELS` | `0` | `run_opencode_batch.sh` | Set to `1` to hard-fail on models outside the cheap allowlist. |

**Supervised test edits.** To allow edits to existing tests, a human either sets
`ALLOW_TEST_EDIT=1` or creates `.harness/.allow_test_edit` (for example,
`touch .harness/.allow_test_edit`). The approval file expires after 15 minutes and is removed
automatically once stale.

**Batch exit codes.** `0` all agents GREEN, `1` at least one agent failed or timed out,
`2` at least one agent requested `NEEDS_HITM` (takes precedence), `64` invalid arguments
or manifest.

## Security and Privacy

- **Read-only analysis.** Audit scripts open SQLite databases in read-only mode (`mode=ro`)
  and do not modify telemetry.
- **Redaction.** Audit output redacts token-, password-, and API-key-like values, database
  URLs, email addresses, and common provider key prefixes before printing or exporting.
  Redaction is pattern-based; review exported reports before sharing them.
- **No credential reads.** The primary audit is designed not to read credential files or raw
  prompts. It reports aggregate metrics only.
- **Secret guard.** `guard_secrets.py` blocks agent access to `.env` files, private keys,
  certificates, and infrastructure state files.
- **Synthetic sample.** `examples/sample_session.jsonl` is fabricated for demonstration. It
  contains no real project data.
- **Human override.** Bypass variables (`ALLOW_INFRA_EDIT`, `ALLOW_LOOP_RETRY`) and the
  test-edit approval file exist for supervised human use. Do not grant them to agents.

## Known Issues

- `ruff check .` currently reports two `SIM102` findings in `hooks/guard_secrets.py` and
  `hooks/guard_venv_and_timeouts.py`. `scripts/verify_harness.sh` lints only `scripts/`,
  so it passes.

## Roadmap

- Resolve the `SIM102` findings in `hooks/` and run `ruff check .` as part of verification.
- Add unit tests for each hook's allow and deny decisions.
- Wire `guard_venv_and_timeouts.py` into the example configuration, or document why it is excluded.
- Add a reproducible synthetic telemetry generator so the audit can be demonstrated on
  multi-session data.
- Add CI that runs `verify_harness.sh` on every change.

## License

No license file is included yet. Add one before publishing or reusing this code.

## Scripts

- `scripts/audit_fix_gaps.sh` — Scans recent fix/revert commits and checks test coverage for regression patterns.

## Regression & Drift Audit

- `scripts/audit_fix_gaps.py` — Clusters `fix`/`hotfix`/`revert` commits into failure families, detects co-change temporal test drift, flags GitHub Actions `paths:` blindspots & Python AST drift, and suggests targeted tests (`v2.0` JSON schema, `--baseline`; see [`docs/AUDIT_FIX_GAPS.md`](docs/AUDIT_FIX_GAPS.md)).
- `tests/test_audit_fix_gaps.py` — Stdlib `unittest` suite (pytest-compatible) covering glob matching, workflow filters, drift scoring, AST drift, and baselines.
