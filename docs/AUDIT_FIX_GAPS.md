# Regression Gap Audit (`scripts/audit_fix_gaps.py`)

`scripts/audit_fix_gaps.py` is a deterministic, stdlib-only Python utility that inspects recent `fix`, `hotfix`, and `revert` commits in any Git repository, clusters them into **failure families**, and checks whether regression tests reference the changed symbols or still assert symbols that were removed from production code.

It replaces manual keyword-based shell `grep` scans, which require hand-maintained term lists and suffer from substring false positives and cache noise.

## Why Move Beyond Manual Keyword `grep`?

In real post-wave audits, running multiple manual `grep` passes across production failure areas produced genuine wins (such as catching a removed proxy config key still asserted by a security test), but also exposed recurring failure modes of raw text matching:

| Raw Keyword Example | What Matched by Mistake | Why It Was Not Coverage |
| :--- | :--- | :--- |
| `413` (HTTP status) | IPv6 literal (`2001:0000:4136:...`) and benchmark count (`4413 requests`) | Unbounded substring match |
| `simulate` (endpoint name) | `"simulated API response"` in a concurrency test | Partial-word match |
| `MOCK_PHONE_VALUE` | Seed row in a user fixture table | Data fixture, not an assertion preventing fallback |
| `API_AUTH_TOKEN` | Inbound webhook signature verification tests | Different flow sharing the same env var name |

The legacy Bash script also had structural bugs:
- Scanning compiled bytecode under `__pycache__/` (`*.pyc`).
- False `No references matched` warnings caused by `| head` pipeline `SIGPIPE` behavior.
- Missing frontend test locations (`frontend/__tests__/`, `frontend/e2e/`).
- Repeated commit logs and directory listings across every manual run.

## How the Upgraded Script Works (3 Deterministic Layers)

No LLM calls and no manually maintained keyword lists are required.

1. **Auto-Clustering into Failure Families**
  - Groups non-merge commits matching `^(fix|hotfix|revert)(scope)!?:`.
  - Uses the normalized Conventional Commit scope first (for multi-scope commits such as `fix(webhooks,ssrf):`, the primary scope is used).
  - Falls back to the top directory path of the first changed file (for example, `infra/quadlets`) when a commit has no scope.
  - Marks commits that changed non-test files without touching any test file as `[NO_TEST]`.

2. **Automatic Diff-Token Extraction & Noise Filtering**
- Runs `git show` only against non-test, non-skipped files so extracted symbols represent production behavior rather than test boilerplate or lockfiles (`uv.lock`, `package-lock.json`, `pnpm-lock.yaml`, etc.).
  - Extracts `UPPER_SNAKE_CASE` constants/env vars (5+ chars, prioritized first) and identifiers (6+ chars), ignoring a case-insensitive stop-token list.
  - Searches backend and frontend test directories (`tests`, `test`, `spec`, `e2e`, `frontend/__tests__`, `frontend/e2e`, or custom `--test-dirs`) using **strict word boundaries (`\b`)**, skipping `__pycache__`, `node_modules`, `.next`, `.pyc`, and `.log` files.

3. **Cross-Boundary Drift Detection (`[STALE?]`)**
- Identifies symbols removed in a fix diff (`-` without matching `+` in that commit).
  - Verifies each candidate (8+ chars) against the **current tracked non-test source corpus** (`git ls-files`) so symbols that were simply moved or re-added in a later commit do not trigger false alarms.
  - Flags any symbol absent from current non-test code that is still referenced in a test file (for example, a removed `failure_policy` config key still asserted in `tests/security/...`).

## Usage

```bash
# Audit the last 40 non-merge commits in the current repository
python3 scripts/audit_fix_gaps.py

# Target another repository with a deeper commit window
python3 scripts/audit_fix_gaps.py /path/to/repo --limit 100

# Filter to a single failure family and customize test directories
python3 scripts/audit_fix_gaps.py /path/to/repo \
  --family proxy \
  --test-dirs tests,frontend/__tests__,frontend/e2e

# Emit machine-readable JSON for nightly audits or AI triage agents
python3 scripts/audit_fix_gaps.py /path/to/repo --json

# Fail CI / pre-release checks when [STALE?] assertions remain
python3 scripts/audit_fix_gaps.py /path/to/repo --fail-on-stale

```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed cleanly (no stale references when `--fail-on-stale` is set) |
| `1` | One or more `[STALE?]` references detected with `--fail-on-stale` |
| `64` | Invalid CLI argument or target path is not a Git repository |

## Sample Output

```text
Scanned last 40 non-merge commits in /path/to/repo | test files: 18 (tests, frontend/__tests__)

=== Family: proxy (2 fix(es), 0 touched tests) ===
- 9a78d2b fix(proxy): drop deprecated failure_policy key [NO_TEST]
  [OK ] FAIL_CLOSED                      -> 1 test file(s)
  [OK ] failure_policy                   -> 1 test file(s)
  [GAP] timeout_ms                       -> 0 test file(s)
  [STALE?] Removed from non-test code but still referenced in tests:
    ! FAIL_CLOSED -> tests/security/test_proxy_config.py
    ! failure_policy -> tests/security/test_proxy_config.py

```

## Boundaries & Honest Limitations

Treat `audit_fix_gaps.py` as a **triage radar** (ideal after a large refactor wave or in a weekly scheduled workflow), **not** as proof of semantic test coverage:

- `[OK]` confirms only that a symbol appears inside a test file as a whole word — not that the test asserts the critical edge case or security invariant.
- Cross-file/runtime configuration drift (for example, production secret mismatches, container pod/unit drift, or swallowed `|| true` shell errors) will **not** be discovered by commit-to-test symbol matching. Pair this audit with hard CI/deploy gates, config validators, and runtime parity checks.
