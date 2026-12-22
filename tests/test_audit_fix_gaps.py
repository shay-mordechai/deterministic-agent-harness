"""Unit tests for scripts/audit_fix_gaps.py (stdlib unittest; pytest-compatible)."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "audit_fix_gaps.py"


def load_module():
    spec = importlib.util.spec_from_file_location("audit_fix_gaps", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module spec from {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["audit_fix_gaps"] = mod
    spec.loader.exec_module(mod)
    return mod


afg = load_module()


class TestAuditFixGaps(unittest.TestCase):
    def test_glob_matching_with_double_star(self) -> None:
        self.assertTrue(afg.path_matches_globs("src/a.py", ["src/**/*.py"]))
        self.assertTrue(afg.path_matches_globs("src/deep/b/c.py", ["src/**/*.py"]))
        self.assertFalse(afg.path_matches_globs("infra/proxy.yaml", ["src/**/*.py"]))
        self.assertTrue(
            afg.path_matches_globs("tests/security/test_proxy.py", ["tests/**"])
        )

    def test_workflow_filter_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "verify.yml").write_text(
                (
                    "name: Verify\n"
                    "on:\n"
                    "  pull_request:\n"
                    "    paths:\n"
                    "      - 'src/**'\n"
                    "      - 'tests/**'\n"
                    "    paths-ignore:\n"
                    "      - 'docs/**'\n"
                    "  push:\n"
                    "    paths: ['src/**/*.py', 'tests/**/*.py']"
                ),
                encoding="utf-8",
            )
            filters = afg.parse_workflow_filters(repo)
            self.assertEqual(len(filters), 1)
            self.assertTrue(
                afg.workflow_triggers_for(filters[0], "tests/security/test_proxy.py")
            )
            self.assertFalse(afg.workflow_triggers_for(filters[0], "infra/proxy.yaml"))
            self.assertFalse(afg.workflow_triggers_for(filters[0], "docs/guide.md"))

    def test_extract_diff_tokens_ops_and_noise_filter(self) -> None:
        diff = (
            "+NEW_FEATURE_FLAG = True\n"
            "+HTTP_403_FORBIDDEN\n"
            "-old_helper_name()\n"
            "+renamed_var = 1\n"
            "-renamed_var = 2"
        )
        counts, ops, removed = afg.extract_diff_tokens(diff)
        self.assertNotIn("HTTP_403_FORBIDDEN", counts)
        self.assertEqual(ops["NEW_FEATURE_FLAG"], {"ADDED"})
        self.assertEqual(ops["old_helper_name"], {"REMOVED"})
        self.assertEqual(ops["renamed_var"], {"MODIFIED"})
        self.assertEqual(removed, {"old_helper_name"})

    def test_assertion_context_classification(self) -> None:
        ctx_assert, line_no = afg.classify_reference_context(
            'x = 1\nassert cfg["failure_policy"] == "FAIL_CLOSED"\n',
            re.compile(r"\bfailure_policy\b"),
        )
        self.assertEqual((ctx_assert, line_no), ("assertion", 2))

        ctx_ref, line_ref = afg.classify_reference_context(
            'seed = {"mock_phone": "000"}\n',
            re.compile(r"\bmock_phone\b"),
        )
        self.assertEqual((ctx_ref, line_ref), ("reference", 1))

    def test_end_to_end_drift_ast_blindspots_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / "src").mkdir()
            (repo / "infra").mkdir()
            (repo / "tests" / "security").mkdir(parents=True)

            (repo / ".github" / "workflows" / "verify.yml").write_text(
                "on:\n  pull_request:\n    paths:\n      - 'src/**'\n      - 'tests/**'\n",
                encoding="utf-8",
            )
            (repo / "src" / "auth.py").write_text(
                "def verify(token: str, audience: str) -> bool:\n    return token == audience\n",
                encoding="utf-8",
            )
            (repo / "infra" / "proxy.yaml").write_text(
                "timeout_ms: 5000\n", encoding="utf-8"
            )
            (repo / "tests" / "security" / "test_proxy.py").write_text(
                'def test_p():\n    assert "proxy.yaml" in "proxy.yaml"\n'
                '    assert cfg["failure_policy"] == "FAIL_CLOSED"\n',
                encoding="utf-8",
            )
            (repo / "tests" / "test_auth.py").write_text(
                "from src.auth import verify\n"
                "def test_v(monkeypatch):\n"
                '    monkeypatch.setattr(object, "old_helper", lambda: 1)\n'
                "    verify('abc')\n",
                encoding="utf-8",
            )

            def fake_run_git(_r: Path, *args: str) -> subprocess.CompletedProcess[str]:
                cmd = " ".join(args)
                if args[0] == "rev-parse":
                    return subprocess.CompletedProcess(args, 0, "true\n", "")
                if args[0] == "log" and "@@@%ct%x1f%H%x1f%s" in cmd:
                    log_data = (
                        "@@@1700000400\x1fh4\x1ffix(proxy): drop failure_policy\n"
                        "infra/proxy.yaml\n"
                        "@@@1700000300\x1fh3\x1ffix(proxy): tweak timeout\n"
                        "infra/proxy.yaml\n"
                        "@@@1700000200\x1fh2\x1ffix(proxy): initial rule\n"
                        "infra/proxy.yaml\n"
                        "tests/security/test_proxy.py\n"
                        "@@@1700000100\x1fh1\x1ffeat(proxy): add proxy config\n"
                        "infra/proxy.yaml\n"
                        "tests/security/test_proxy.py"
                    )
                    return subprocess.CompletedProcess(args, 0, log_data, "")
                if args[0] == "log" and "-p" in args:
                    return subprocess.CompletedProcess(
                        args, 0, "+assert True\n-assert False\n", ""
                    )
                if args[0] == "log" and "--format=%h%x1f%ct%x1f%s" in cmd:
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        "h4\x1f1700000400\x1ffix(proxy): drop failure_policy\n",
                        "",
                    )
                if args[0] == "log" and "-n1" in args:
                    return subprocess.CompletedProcess(args, 0, "1700000400\n", "")
                if args[0] == "show" and "--name-only" in args:
                    return subprocess.CompletedProcess(
                        args, 0, "infra/proxy.yaml\n", ""
                    )
                if args[0] == "show" and len(args) > 1 and ":" in args[1]:
                    if args[1].endswith("src/auth.py"):
                        old_py = (
                            "def verify(token: str) -> bool:\n    return bool(token)\n"
                            "def old_helper():\n    return 1\n"
                        )
                        return subprocess.CompletedProcess(args, 0, old_py, "")
                    return subprocess.CompletedProcess(args, 128, "", "")
                if args[0] == "show":
                    return subprocess.CompletedProcess(
                        args, 0, "-failure_policy:\n+timeout_ms: 5000\n", ""
                    )
                if args[0] == "ls-files" and "--others" not in args:
                    return subprocess.CompletedProcess(
                        args, 0, "infra/proxy.yaml\nsrc/auth.py\n", ""
                    )
                if args[0] == "diff" and "--name-only" in args:
                    return subprocess.CompletedProcess(
                        args, 0, "infra/proxy.yaml\nsrc/auth.py\n", ""
                    )
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(afg, "run_git", side_effect=fake_run_git):
                rep = afg.build_report(
                    repo=repo,
                    limit=40,
                    commit_range=None,
                    drift_limit=200,
                    min_coupling=0.35,
                    min_fixes_after=2,
                    test_dirs=afg.DEFAULT_TEST_DIRS,
                    max_tokens=10,
                    family_filter=None,
                    base_ref="origin/main",
                    include_working_diff=False,
                )

            self.assertEqual(rep["schema_version"], "2.1")
            self.assertEqual(len(rep["drift_alerts"]), 1)
            self.assertEqual(rep["drift_alerts"][0]["fixes_since_test"], 2)
            self.assertEqual(rep["drift_alerts"][0]["drift_score"], 1.0)
            self.assertEqual(len(rep["workflow_blindspots"]), 1)
            kinds = {d["kind"] for d in rep["ast_drifts"]}
            self.assertEqual(kinds, {"REMOVED_IMPORT", "SIGNATURE_CHANGE"})
            self.assertEqual(
                rep["families"][0]["stale_references"][0]["context"], "assertion"
            )

            baseline_file = repo / "baseline.json"
            baseline_doc = json.loads(json.dumps(rep))
            baseline_doc["families"][0]["tokens"].append(
                {"token": "OLD_MISSING", "status": "GAP"}
            )
            baseline_file.write_text(json.dumps(baseline_doc), encoding="utf-8")
            bd = afg.compute_baseline_diff(rep, baseline_file)
            self.assertEqual(bd["resolved_gaps"], ["proxy:OLD_MISSING"])
            self.assertEqual(bd["stale_reduction_pct"], 0.0)

    def test_negative_guard_filtering(self) -> None:
        cases = [
            (
                'assert "LEGACY_PASS" not in script_text',
                "LEGACY_PASS",
                "negative_guard",
            ),
            ('self.assertNotIn("OLD_API_KEY", out)', "OLD_API_KEY", "negative_guard"),
            (
                'expect(env).not.toContain("PLACEHOLDER_KEY")',
                "PLACEHOLDER_KEY",
                "negative_guard",
            ),
            (
                'assert cfg["failure_policy"] == "FAIL_CLOSED"',
                "failure_policy",
                "assertion",
            ),
            (
                'assert "OLD_KEY" not in cfg2\nassert cfg["OLD_KEY"] == "active"',
                "OLD_KEY",
                "assertion",
            ),
        ]
        for content, tok, expected in cases:
            pat = re.compile(rf"\b{re.escape(tok)}\b")
            got, _ = afg.classify_reference_context(content, pat)
            self.assertEqual(got, expected, msg=f"Failed for {tok!r} in {content!r}")

    def test_heavily_asserted_test_does_not_zero_drift_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "src" / "pipe.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "tests" / "test_pipe.py").write_text(
                "def test_ok():\n    assert True\n", encoding="utf-8"
            )

            day = 86400
            t0 = 1700000000
            log_data = (
                f"@@@{t0 + 5 * day}\x1fh4\x1ffix(pipe): fix 2\n"
                "src/pipe.py\n"
                f"@@@{t0 + 3 * day}\x1fh3\x1ffix(pipe): fix 1\n"
                "src/pipe.py\n"
                f"@@@{t0}\x1fh2\x1ffeat(pipe): update both\n"
                "src/pipe.py\n"
                "tests/test_pipe.py\n"
                f"@@@{t0 - day}\x1fh1\x1ffeat(pipe): init\n"
                "src/pipe.py\n"
                "tests/test_pipe.py"
            )

            def fake_git(_r: Path, *args: str) -> subprocess.CompletedProcess[str]:
                cmd = " ".join(args)
                if args[0] == "log" and "@@@%ct%x1f%H%x1f%s" in cmd:
                    return subprocess.CompletedProcess(args, 0, log_data, "")
                if args[0] == "log" and "-p" in args:
                    return subprocess.CompletedProcess(
                        args, 0, "+assert True\n" * 66, ""
                    )
                return subprocess.CompletedProcess(args, 0, "", "")

            with mock.patch.object(afg, "run_git", side_effect=fake_git):
                alerts, _ = afg.analyze_cochange_and_drift(
                    repo=repo,
                    test_dirs=afg.DEFAULT_TEST_DIRS,
                    drift_limit=200,
                    min_coupling=0.35,
                    min_fixes_after=2,
                )

            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["window_assertion_delta"], 66)
            self.assertEqual(alerts[0]["stale_days"], 5)
            self.assertEqual(alerts[0]["drift_score"], 1.0)


if __name__ == "__main__":
    unittest.main()
