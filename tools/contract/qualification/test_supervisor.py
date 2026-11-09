# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fault injection only; never load or execute a real estimator."""
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("estimator_supervisor", Path(__file__).with_name("qualify.py"))
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


class SupervisorEvidenceTests(unittest.TestCase):
    def run_fake(self, stdout, stderr=b"", code=1, timeout=False):
        process = Mock(pid=123, returncode=code)
        process.communicate.side_effect = [subprocess.TimeoutExpired("synthetic", 10), (stdout, stderr)] if timeout else None
        if not timeout:
            process.communicate.return_value = (stdout, stderr)
        with patch.object(supervisor.subprocess, "Popen", return_value=process), patch.object(supervisor.os, "killpg") as kill:
            result = supervisor.run_case("synthetic-node", "single", 7, 10)
        self.assertEqual(result["mode"], "single")
        self.assertEqual(result["caseIndex"], 7)
        self.assertIn("wallSeconds", result)
        self.assertIn("cumulativeMaxChildRssBytes", result)
        self.assertNotIn("peakChildRssBytes", result)
        return result, kill

    def test_failure_retains_attempt_ledger_and_case_measurements(self):
        output = json.dumps({"status": "FAIL", "referenceYear": 2026, "effectsAttempts": ["fetch"]}).encode()
        result, _ = self.run_fake(output, b"synthetic detail must not escape")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failureKind"], "effect-attempt")
        self.assertEqual(result["effectsAttempts"], ["fetch"])
        self.assertTrue(result["stderrPresent"])
        self.assertNotIn("synthetic detail", json.dumps(result))

    def test_timeout_remains_a_failed_case_with_external_termination(self):
        result, kill = self.run_fake(b"", timeout=True)
        self.assertEqual(result["failureKind"], "external-wall-timeout")
        kill.assert_called_once_with(123, supervisor.signal.SIGKILL)

    def test_malformed_or_missing_evidence_never_passes_or_echoes_raw_output(self):
        for output in [b"synthetic raw detail", b"{}", b"[]", b'{"effectsAttempts":[]}']:
            result, _ = self.run_fake(output, code=0)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["failureKind"], "invalid-structured-output")
            self.assertNotIn("synthetic raw detail", json.dumps(result))

    def test_child_failure_keeps_preceding_completed_results(self):
        # Main reporting retains each row before examining its status.
        source = Path(supervisor.__file__).read_text()
        self.assertLess(source.index("results.append(result)"), source.index('if result["status"] != "PASS"'))


if __name__ == "__main__":
    unittest.main()
