---
name: audit-agent-friction
description: Audit agent friction logs to find recurring questions and tool failures, then update `./skills/*/SKILL.md` and repository instruction files with deterministic fallback rules.
---

1. Read the JSON friction digest produced by your agent harness, any repository instruction files if present, and all `./skills/*/SKILL.md` files.
2. Group recurring questions and failures by root cause (environment or toolchain, hook friction, missing test conventions, or ambiguous requirements).
3. Update existing `./skills/*/SKILL.md` files and repository instruction files with concise fallback ladders and exact commands. Create a new skill only if a recurring failure pattern has no matching skill. Reference protected tooling with explicit relative paths (`./hooks/...`, `./scripts/...`).
4. Never modify `src/`, `tests/`, `./hooks/`, or `./config/`, and never weaken any security guardrail.
5. Output a summary table (`Pattern | Count | Root Cause | Skill Updated`) and run `git diff --stat -- skills/`.
