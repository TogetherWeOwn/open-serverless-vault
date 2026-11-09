# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import tempfile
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

    def test_exact_synthetic_command_has_no_optional_namespace_or_broad_mount(self):
        mounts = [{"source": "/usr/bin/true", "destination": "/probe/true"}]
        self.assertEqual(reader.bwrap_command(mounts), [
            "/usr/bin/bwrap", "--unshare-user", "--unshare-ipc", "--unshare-pid",
            "--unshare-net", "--unshare-uts", "--uid", "1001", "--gid", "1001",
            "--cap-drop", "ALL", "--clearenv", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr/bin/true", "/probe/true", "--dir", "/work",
            "--chdir", "/work", "--", "/probe/true",
        ])

    def test_unsafe_platform_file_or_alias_is_rejected(self):
        for mode, owner in ((stat.S_IFREG | 0o4755, 0), (stat.S_IFREG | 0o775, 0),
                            (stat.S_IFLNK | 0o777, 1001)):
            with self.subTest(mode=mode, owner=owner), patch.object(
                reader.Path, "resolve", return_value=Path("/usr/bin/true")
            ), patch.object(reader.Path, "lstat", return_value=Mock(st_mode=mode, st_uid=owner)):
                with self.assertRaises(ValueError):
                    reader.secure_file("/usr/bin/true")

    def test_file_capabilities_are_rejected(self):
        metadata = Mock(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        with patch.object(reader.Path, "resolve", return_value=Path("/usr/bin/true")), patch.object(
            reader.Path, "lstat", return_value=metadata
        ), patch.object(reader.Path, "stat", return_value=metadata), patch.object(
            reader.os, "listxattr", return_value=["security.capability"]
        ):
            with self.assertRaises(ValueError):
                reader.secure_file("/usr/bin/true")

    def test_unsupported_option_stops_before_service_or_runtime_discovery(self):
        observations = [{"status": "STARTED", "output": "synthetic version"},
                        {"status": "STARTED", "output": "--unshare-user --ro-bind"}]
        with patch.object(reader.os, "getuid", return_value=1001), patch.object(
            reader.os, "getgid", return_value=1001
        ), patch.object(reader, "secure_file", return_value={"sha256": reader.BWRAP_HASH}), patch.object(
            reader, "probe", side_effect=observations
        ) as probe, patch.object(reader, "runtime_mounts") as runtime:
            result = reader.strict_bwrap_probe({}, "/synthetic")
        runtime.assert_not_called()
        self.assertEqual(probe.call_count, 2)
        self.assertIn("unsupported mandatory options", result["reason"])
        self.assertEqual(result["status"], "HOLD")

    def test_child_refuses_identity_nnp_or_capability_drift_without_exec(self):
        state = {"uid": 1001, "gid": 1001, "NoNewPrivs": "1", **{
            key: "0000000000000000" for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}}
        for field, value in (("uid", 0), ("gid", 0), ("NoNewPrivs", "0"),
                             ("CapEff", "1"), ("CapBnd", "1"), ("CapAmb", "1")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as scratch:
                plan = Path(scratch) / "plan.json"
                plan.write_text("{}")
                receipt = Path(scratch) / "receipt.json"
                with patch.object(reader, "process_state", return_value={**state, field: value}), patch.object(
                    reader.os, "execve"
                ) as execute:
                    self.assertEqual(reader.synthetic_child(plan, receipt), 1)
                execute.assert_not_called()
                self.assertEqual(json.loads(receipt.read_text())["status"], "HOLD")

    def test_synthetic_service_failure_is_not_retried_and_is_cleaned(self):
        mounts = [{"source": "/usr/bin/true", "destination": "/probe/true"}]
        started = {"status": "STARTED", "output": ""}
        denied = {"status": "UNAVAILABLE", "output": "synthetic namespace denied", "exitCode": 1}
        responses = [started, {**started, "output": " ".join(reader.BWRAP_OPTIONS)}, denied,
                     started, started, {**started, "output": "ActiveState=inactive\nMainPID=0\n"}, started]
        with tempfile.TemporaryDirectory() as scratch, patch.object(reader.os, "getuid", return_value=1001), patch.object(
            reader.os, "getgid", return_value=1001
        ), patch.object(reader, "secure_file", return_value={"sha256": reader.BWRAP_HASH}), patch.object(
            reader, "runtime_mounts", return_value=mounts
        ), patch.object(reader, "probe", side_effect=responses) as probe:
            result = reader.strict_bwrap_probe({}, scratch)
        commands = [call.args[0] for call in probe.call_args_list]
        launches = [command for command in commands if command[0] == "/usr/bin/systemd-run"]
        self.assertEqual(len(launches), 1)
        self.assertIn("--property=NoNewPrivileges=yes", launches[0])
        self.assertIn("--property=CapabilityBoundingSet=", launches[0])
        self.assertEqual(result["launch"], denied)
        self.assertTrue(result["unitInactiveObserved"])
        self.assertFalse(result["cleanupVerified"])
        self.assertEqual(result["cleanupCgroup"], "UNPROVED")
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["readerExecution"], "NOT_RELEASED")

    def test_populated_cgroup_prevents_verified_cleanup_even_with_inactive_unit(self):
        original_read = Path.read_text
        started = {"status": "STARTED", "output": ""}
        def read(path, *args, **kwargs):
            if path.name == "cgroup.events":
                return "populated 1\nfrozen 0\n"
            return original_read(path, *args, **kwargs)
        def command(command, environment, scratch):
            if command == ["/usr/bin/bwrap", "--help"]:
                return {**started, "output": " ".join(reader.BWRAP_OPTIONS)}
            if command[0] == "/usr/bin/systemd-run":
                unit = next(value.split("=", 1)[1] for value in command if value.startswith("--unit="))
                Path(command[-1]).write_text(json.dumps({
                    "status": "PRELAUNCH_CHECKS_PASSED",
                    "beforeLauncher": {"cgroup": f"0::/user.slice/{unit}\n"},
                }))
            if command[:3] == ["/usr/bin/systemctl", "--user", "show"]:
                return {**started, "output": "ActiveState=inactive\nMainPID=0\n"}
            return started
        with tempfile.TemporaryDirectory() as scratch, patch.object(reader.os, "getuid", return_value=1001), patch.object(
            reader.os, "getgid", return_value=1001
        ), patch.object(reader, "secure_file", return_value={"sha256": reader.BWRAP_HASH}), patch.object(
            reader, "runtime_mounts", return_value=[]
        ), patch.object(reader, "probe", side_effect=command), patch.object(
            reader.Path, "exists", return_value=True
        ), patch.object(reader.Path, "read_text", read):
            result = reader.strict_bwrap_probe({}, scratch)
        self.assertTrue(result["unitInactiveObserved"])
        self.assertFalse(result["cleanupVerified"])
        self.assertEqual(result["status"], "HOLD")


if __name__ == "__main__":
    unittest.main()
