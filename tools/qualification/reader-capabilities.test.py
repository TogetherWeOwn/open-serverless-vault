# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location(
    "reader_capabilities", Path(__file__).with_name("reader-capabilities.py")
)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


class ReaderPrerequisites(unittest.TestCase):
    def test_platform_drift_stops_without_launching_any_command(self):
        with patch.dict(reader.os.environ, {
            "GITHUB_ACTIONS": "true", "QUAL_HEAD_SHA": "synthetic-head",
            "GITHUB_RUN_ID": "synthetic-run", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_JOB": "synthetic-job", "ImageOS": "different", "ImageVersion": "different",
        }, clear=True), patch.object(reader, "identity", return_value={}), patch.object(reader, "probe") as probe:
            result = reader.observe()
        probe.assert_not_called()
        self.assertEqual(result["readerExecution"], "NOT_RELEASED")
        self.assertFalse(result["acceptedIdentityMatches"])
        self.assertFalse(result["targetAccessed"])

    def test_outside_actions_is_refused(self):
        with patch.dict(reader.os.environ, {}, clear=True):
            with self.assertRaises(AssertionError):
                reader.observe()

    def test_missing_native_launcher_does_not_download_or_substitute(self):
        with patch.object(reader.Path, "is_file", return_value=False), patch.object(reader.subprocess, "Popen") as launch:
            result = reader.probe(["/synthetic/missing"], {}, "/")
        launch.assert_not_called()
        self.assertEqual(result["status"], "UNAVAILABLE")

    def test_permission_denial_is_retained_as_unavailable(self):
        with patch.object(reader.Path, "is_file", return_value=True), patch.object(
            reader.subprocess, "Popen", side_effect=PermissionError("synthetic denial")
        ):
            result = reader.probe(["/synthetic/launcher"], {}, "/")
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("synthetic denial", result["reason"])

    def test_timeout_kills_probe_group_and_does_not_report_started(self):
        child = Mock(pid=12345, returncode=-9)
        child.wait.side_effect = [subprocess.TimeoutExpired("synthetic", 10), None]
        with patch.object(reader.Path, "is_file", return_value=True), patch.object(
            reader.subprocess, "Popen", return_value=child
        ) as launch, patch.object(reader.os, "killpg") as kill:
            result = reader.probe(["/synthetic/launcher"], {"PATH": "/usr/bin"}, "/")
        kill.assert_called_once_with(12345, reader.signal.SIGKILL)
        self.assertTrue(launch.call_args.kwargs["close_fds"])
        self.assertTrue(launch.call_args.kwargs["start_new_session"])
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertTrue(result["timedOut"])


if __name__ == "__main__":
    unittest.main()
