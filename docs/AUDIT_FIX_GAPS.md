# Regression Gap, Co-Change Drift & CI Blindspot Audit (`scripts/audit_fix_gaps.py`)

`scripts/audit_fix_gaps.py` (schema `v2.1`) is a deterministic, stdlib-only Python utility that turns Git history, Python ASTs, and GitHub Actions `paths:` filters into pre-push CI failure prevention. It runs with zero LLM calls and no third-party dependencies.

## Four Deterministic Layers

1. **Failure-Family Regression Audit**
   - Groups non-merge commits matching `^(fix|hotfix|revert)(scope)!?:` by normalized Conventional Commit scope (falling back to the top changed path).
   - Marks commits that modify non-test files without touching any test file as `[NO_TEST]`.
   - Extracts high-signal `UPPER_SNAKE_CASE` constants and identifiers from non-test diffs, tracks diff operation (`ADDED`, `MODIFIED`, `REMOVED`), skips lockfiles/caches/logs/binary files, and filters ubiquitous background noise (SQL DDL, `HTTP_*`, stdlib flags, and tokens appearing in more than 25% of test files when 8+ test files exist).
   - Checks backend and frontend test directories using strict word boundaries (`\b`).
   - Flags removed symbols (8+ chars) absent from current tracked non-test code at `HEAD` that remain referenced in tests as `[STALE?]`, prioritizing `[ASSERTION]` hits (within +/-2 lines of `assert`, `expect`, `raises`, `monkeypatch`, `patch`, or imports) over passive `[REF]` hits, and prints last-touch dates for both source and test files.

2. **Co-Change Temporal Drift (Hotspots)**
   - Scans recent non-merge commits (`--drift-limit`, default `200`) to build a historical source-to-test co-change graph.
   - Identifies coupled test files (`cochanges / source_commits >= --min-coupling`, default `0.35`, with at least 3 commits on the source file) that stopped updating while `fix`/`hotfix`/`revert` commits kept landing on the source file (`fixes_since_test >= --min-fixes-after`, default `2`).
   - Computes net assertion/expect line delta (`window_assertion_delta`) for each flagged test over the window to separate actively maintained tests from stagnant ones:

     ```text
     drift_score = round(fixes_since_test * coupling_ratio, 2)
     ```

3. **Workflow `paths:` Blindspots & Targeted Test Impact (TIA)**
   - When `--base-ref <ref>` or `--check-diff` is supplied, inspects changed files via three couplings: direct Python AST imports, historical Git co-change coupling, and config/container filename references inside tests.
   - Parses GitHub Actions `.github/workflows/*.yml` `on.pull_request` / `on.push` `paths:` and `paths-ignore:` filters (including `**` globs) using stdlib only.
   - Flags `[BLINDSPOT]` when a changed file is skipped by a workflow that **would** trigger for one of its coupled tests — catching silent cross-layer drift before a later PR explodes.
   - Prints a targeted list of impacted tests and optionally outputs a ready-to-run `pytest` command (`--print-pytest-cmd`).

4. **AST Import & Signature Drift**
   - For changed non-test Python files, parses the previous version (`--base-ref` or `HEAD`) and current disk version using `ast`.
   - Flags `SYNTAX_ERROR`, `REMOVED_IMPORT` (removed top-level symbols still imported or patched via `patch`/`setattr` in tests), and `SIGNATURE_CHANGE` (higher minimum positional args, narrower max positional args, or newly added required keyword-only args on functions invoked in importing tests).

## Usage

```bash
# Default audit (failure families + co-change temporal drift)
python3 scripts/audit_fix_gaps.py /path/to/repo

# Deeper drift window + stricter coupling filter
python3 scripts/audit_fix_gaps.py /path/to/repo \
  --limit 80 --drift-limit 250 --min-coupling 0.35 --min-fixes-after 2

# Pre-push local working-tree check with targeted pytest suggestion
python3 scripts/audit_fix_gaps.py /path/to/repo --check-diff --print-pytest-cmd

# PR / CI gate against origin/main
python3 scripts/audit_fix_gaps.py /path/to/repo \
  --base-ref origin/main --fail-on-blindspot

# Audit a specific release/wave range and compare against a saved baseline
python3 scripts/audit_fix_gaps.py /path/to/repo --range v1.0..HEAD --json > current.json
python3 scripts/audit_fix_gaps.py /path/to/repo --range v1.0..HEAD --baseline previous.json
```

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Completed cleanly (no enabled `--fail-on-*` gate triggered) |
| `1` | An enabled gate triggered (`--fail-on-stale`, `--fail-on-drift`, or `--fail-on-blindspot` including `REMOVED_IMPORT`) |
| `64` | Invalid CLI argument, invalid baseline path, or target path is not a Git repository |

### GitHub Actions Integration Example

Replace `<PINNED_SHA>` with a verified commit SHA for `actions/checkout`:

```yaml
name: Regression & Blindspot Guard
on:
  pull_request:
    branches: [main]

jobs:
  audit-drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<PINNED_SHA>
        with:
          fetch-depth: 0
      - name: Run drift, AST, and workflow blindspot checks
        run: |
          python3 scripts/audit_fix_gaps.py . \
            --base-ref origin/${{ github.base_ref }} \
            --fail-on-blindspot \
            --print-pytest-cmd
```

## JSON Schema (`schema_version: "2.1"`)

Top-level keys emitted with `--json`:

- `schema_version`: `"2.0"`
- `meta`: `repo`, `commit_limit`, `commit_range`, `drift_limit`, `min_coupling`, `min_fixes_after`, `base_ref`, `changed_files_count`, `test_dirs_scanned`, `test_files_loaded`, `generated_at_utc`
- `summary`: `families_count`, `fix_commits_count`, `no_test_commits_count`, `no_test_ratio`, `total_tokens_count`, `gap_tokens_count`, `gap_ratio`, `stale_count`, `stale_assertion_count`, `drift_alerts_count`, `ast_drifts_count`, `blindspots_count`, `impacted_tests_count`
- `families[]`: grouped commits, `untested_commits[]`, `tokens[]` (with `ops[]`), and `stale_references[]` (with `context`, `matches[]`, `target_last_date`, `test_last_date`)
- `drift_alerts[]`: source/test pairs sorted by `drift_score`
- `ast_drifts[]`: `SYNTAX_ERROR`, `REMOVED_IMPORT`, and `SIGNATURE_CHANGE` findings
- `workflow_blindspots[]`: workflow `paths:`/`paths-ignore:` mismatches for coupled tests
- `impacted_tests[]`: deduplicated TIA list with `reasons[]` and `triggered_by[]`
- `baseline_diff`: included only when `--baseline` is provided (`resolved_gaps`, `new_gaps`, `resolved_stale`, `new_stale`, `stale_reduction_pct`, `resolved_drift_alerts`, `new_drift_alerts`)

## Sanitized Sample Output (`v2.1`)

```text
Scanned last 40 non-merge commits in /path/to/repo | test files: 93 (tests, frontend/__tests__, frontend/e2e)
Summary: families=1 fixes=1 no_test=1 gaps=1/2 stale=1 (assertion=1) drift_alerts=1 blindspots=1 ast_drifts=2

=== Workflow paths: Blindspots ===
  [BLINDSPOT] .github/workflows/verify.yml: skips 'infra/proxy.yaml' but triggers for coupled test 'tests/security/test_proxy.py'

=== AST Import & Signature Drift ===
  [REMOVED_IMPORT] src/auth.py :: old_helper — Removed symbol 'old_helper' is still imported/patched in tests -> tests/test_auth.py
  [SIGNATURE_CHANGE] src/auth.py :: verify — min positional args 1->2 -> tests/test_auth.py

=== Co-Change Temporal Drift (Hotspots) ===
  [DRIFT score=2.0] infra/proxy.yaml <-> tests/security/test_proxy.py | coupling=50% (2/4) | fixes_since_test=2 (test=2026-10-12, src=2026-12-01, assert_delta=+0)

=== Targeted Test Impact (TIA) ===
  * tests/security/test_proxy.py [cochange(50%), config_ref]
  * tests/test_auth.py [ast_import]

Suggested command: pytest tests/security/test_proxy.py tests/test_auth.py
```

## Real-World Triage Example (Sanitized Multi-Stack Run)

The table below summarizes a sanitized real-world triage run on a production Python/FastAPI + Next.js repository (`93` test files across `tests`, `frontend/__tests__`, and `frontend/e2e`). All repository names, commit SHAs, file paths, vendors, pricing constants, and credentials have been anonymized.

| Triage Class | Sanitized Example | Meaning & Action |
| :--- | :--- | :--- |
| **True Drift (P0)** | `messaging_webhook.py`, `leads_router.py`, `campaign_worker.py`, `followup_tasks.py`, `social_adapter.py` vs. `tests/test_messaging_pipeline.py` (`assert_delta=+66`, test untouched for 5 days while 5 core files received security fixes) | Core messaging/webhook pipeline received fixes without updating the pipeline test. Highest-priority gap to close before onboarding managed accounts. |
| **True Stale (Check)** | `tests/security/test_pdf_path_traversal.py` (`absolute_output_dir`, `output_path`, test 15 days older than fix) | Review whether assertions still check renamed variables or superseded paths. |
| **True `NO_TEST` (P1)** | Billing webhook fix (`PLAN_PRICE_MINOR`, `SUPPORTED_CURRENCY`, `CHECKOUT_TOKEN_PREFIX`), guardrail fix (entity-safe `MAX_INPUT_CHARS`), auth UI bridge component | Billing and guardrail changes shipped without dedicated regression tests. |
| **Negative Guards (Not Stale)** | `[STALE?]` hits on `EXAMPLE_LEGACY_PASS`, `PLACEHOLDER_API_KEY_1/2`, `failure_policy` | Negative regression assertions (`assert "old_secret" not in ...`) proving removed values stay gone. Never delete these — isolated under `[NEG_GUARD]` in `v2.1`. |
| **Noise Tokens** | `DECLARE`, `NULLIF`, `ELSIF`, `LANGUAGE`, `postcss`, `tsconfig`, `RUFF_BIN`, `FE_DIR` | SQL/tooling/shell tokens added to `STOP_TOKENS_LOWER` in `v2.1`. |

### Changes Folded Into `v2.1`

- **Fixed `drift_score=0.0` bug:** In `v2.0`, damping by full-window `window_assertion_delta / total_fixes_in_window` zeroed out heavily asserted tests (`assert_delta=+66`) even when **zero** assertions were added after subsequent fixes. `v2.1` uses `round(fixes_since_test * coupling_ratio, 2)` and records `stale_days`, keeping `window_assertion_delta` as context.
- **Separated `[NEG_GUARD]` from `[STALE?]`:** Negated assertions (`not in`, `assertNotIn`, `assertIsNone`, `assertFalse`, `.not.toContain`, `.not.toBe`, `not hasattr`) are tracked in `families[].negative_guards` and `summary.negative_guards_count`, and do not trigger `--fail-on-stale`.
- **Expanded `STOP_TOKENS_LOWER`:** Added `declare`, `elsif`, `fe_dir`, `language`, `nullif`, `postcss`, `ruff_bin`, and `tsconfig`.

## Boundaries & Honest Limitations

- Treat `drift_alerts` and `[STALE?]` as **triage signals** rather than proof of broken semantics; co-change history requires repeated commits (`>= 3` on a source file) and can miss brand-new modules without history.
- AST signature checks inspect top-level functions and direct imports/calls; dynamic dispatch, class method overrides, and TypeScript/JS AST drift are out of scope for the stdlib-only analyzer.
- Pair this script with real CI checks (`pytest`, type checks, container build/config validators, and runtime parity checks).
