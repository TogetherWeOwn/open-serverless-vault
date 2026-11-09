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
        ), patch.object(reader, "probe", side_effect=responses) as probe, patch.object(
            reader, "diagnostic_support", return_value={"status": "SUPPORT_OBSERVED"}
        ), patch.object(reader, "diagnostic_probe", return_value=started):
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
        def command(command, environment, scratch, **kwargs):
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
        ), patch.object(reader.Path, "read_text", read), patch.object(
            reader, "diagnostic_support", return_value={"status": "SUPPORT_OBSERVED"}
        ), patch.object(reader, "diagnostic_probe", return_value=started):
            result = reader.strict_bwrap_probe({}, scratch)
        self.assertTrue(result["unitInactiveObserved"])
        self.assertFalse(result["cleanupVerified"])
        self.assertEqual(result["status"], "HOLD")


class BoundedJournal(unittest.TestCase):
    unit = "osv-synthetic-" + "a" * 32 + ".service"
    start = "2026-11-09 01:00:00.123456 UTC"
    end = "2026-11-09 01:00:01.654321 UTC"

    def test_journal_query_is_exact_user_unit_window_and_preserves_only_diagnostic_fields(self):
        message = "synthetic capability setup: Operation not permitted ::warning::inert"
        budget = Mock()
        budget.run.return_value = {"status": "STARTED", "output": json.dumps({
            "USER_UNIT": self.unit, "MESSAGE": message, "ERRNO": "1",
            "INVOCATION_ID": "synthetic-invocation", "ENVIRONMENT": "must not retain",
        }), "outputBytes": 200}
        result = reader.unit_journal(budget, self.unit, self.start, self.end)
        budget.run.assert_called_once_with([
            "/usr/bin/journalctl", "--user", f"--unit={self.unit}",
            f"--since={self.start}", f"--until={self.end}", "--lines=64", "--output=json", "--no-pager",
        ])
        self.assertEqual(result["status"], "RECORDS_OBSERVED")
        self.assertEqual(result["records"][0]["MESSAGE"], message)
        self.assertNotIn("ENVIRONMENT", result["records"][0])
        self.assertNotIn("output", result)

    def test_no_globs_or_other_units_can_reach_journal(self):
        for unit in ("osv-synthetic-*", "other.service", self.unit + " --system"):
            budget = Mock()
            with self.subTest(unit=unit), self.assertRaises(ValueError):
                reader.unit_journal(budget, unit, self.start, self.end)
            budget.run.assert_not_called()

    def test_empty_malformed_denied_and_record_overflow_are_not_observed_success(self):
        for observation, status in (
            ({"status": "STARTED", "output": ""}, "EMPTY"),
            ({"status": "STARTED", "output": "not JSON"}, "MALFORMED_JSON"),
            ({"status": "STARTED", "output": "[]"}, "MALFORMED_JSON"),
            ({"status": "STARTED", "output": "{}\n" * 65}, "RECORD_LIMIT"),
            ({"status": "UNAVAILABLE", "output": "synthetic access denied"}, "UNAVAILABLE"),
            ({"status": "OUTPUT_LIMIT", "output": "{}"}, "OUTPUT_LIMIT"),
            ({"status": "TIME_LIMIT", "output": "{}"}, "TIME_LIMIT"),
        ):
            with self.subTest(status=status):
                budget = Mock()
                budget.run.return_value = observation
                result = reader.unit_journal(budget, self.unit, self.start, self.end)
                self.assertEqual(result["status"], status)
                self.assertNotIn("records", result)

    def test_aggregate_budget_is_not_reset_per_subprocess(self):
        environment = {"LANG": "C"}
        with patch.object(reader.time, "monotonic", side_effect=[0, 0, 3, 3, 7]), patch.object(
            reader, "diagnostic_probe", side_effect=[
                {"status": "STARTED", "outputBytes": 100},
                {"status": "STARTED", "outputBytes": 200},
            ]
        ) as probe:
            budget = reader.DiagnosticBudget(environment, "/synthetic")
            budget.run(["/usr/bin/systemctl", "--version"])
            budget.run(["/usr/bin/journalctl", "--version"])
        self.assertEqual(probe.call_args_list[0].kwargs, {"deadline": 10, "output_limit": 65536})
        self.assertEqual(probe.call_args_list[1].kwargs, {"deadline": 10, "output_limit": 65436})
        self.assertEqual(budget.receipt["elapsedSeconds"], 7)
        self.assertEqual(budget.receipt["outputBytes"], 300)
        self.assertEqual(probe.call_args.args[1], environment)

    def test_exhausted_budget_never_starts_another_command(self):
        for field, value in (("elapsedSeconds", 10), ("outputBytes", 65536)):
            budget = reader.DiagnosticBudget({}, "/synthetic")
            budget.receipt[field] = value
            with self.subTest(field=field), patch.object(reader, "diagnostic_probe") as probe:
                result = budget.run(["/usr/bin/journalctl"])
            probe.assert_not_called()
            self.assertEqual(result["status"], "BUDGET_EXHAUSTED")

    def test_timeout_and_output_limit_have_explicit_outcomes(self):
        for status in ("TIME_LIMIT", "OUTPUT_LIMIT"):
            with self.subTest(status=status), patch.object(reader.time, "monotonic", return_value=0), patch.object(
                reader, "diagnostic_probe", return_value={"status": status}
            ):
                budget = reader.DiagnosticBudget({}, "/synthetic")
                self.assertEqual(budget.run(["/usr/bin/journalctl"])["status"], status)

    def test_observer_worker_bounds_combined_capture_and_closes_ambient_descriptors(self):
        output = Mock()
        child = Mock()
        child.wait.return_value = 0
        with patch.object(reader.os, "setpgid"), patch.object(reader.os, "write") as write, patch.object(
            reader.subprocess, "Popen", return_value=child
        ) as launch, patch.object(reader, "probe_limits") as limits:
            reader.diagnostic_worker(["/usr/bin/journalctl"], {"LANG": "C"}, "/synthetic", output, 44, 5)
            launch.call_args.kwargs["preexec_fn"]()
        limits.assert_called_once_with(5)
        self.assertIs(launch.call_args.kwargs["stdout"], output)
        self.assertEqual(launch.call_args.kwargs["stderr"], reader.subprocess.STDOUT)
        self.assertEqual(launch.call_args.kwargs["stdin"], reader.subprocess.DEVNULL)
        self.assertTrue(launch.call_args.kwargs["close_fds"])
        write.assert_called_once_with(44, b'{"exitCode": 0}')

    def parent_observation(self, startup_seconds, data=b"", ready=False):
        clock = Mock(return_value=0)
        def fork():
            clock.return_value = startup_seconds
            return 12345
        output = Mock()
        output.read.return_value = data
        with patch.object(reader.time, "monotonic", clock), patch.object(reader.os, "fork", side_effect=fork), patch.object(
            reader.tempfile, "TemporaryFile"
        ) as temporary, patch.object(reader.os, "pipe", return_value=(41, 42)), patch.object(
            reader.os, "close"
        ), patch.object(reader.os, "setpgid"), patch.object(reader.os, "killpg") as kill, patch.object(
            reader.os, "waitpid", return_value=(0, 0)
        ) as reap, patch.object(reader.select, "select", return_value=([41] if ready else [], [], [])) as select, patch.object(
            reader.os, "read", return_value=b'{"exitCode": 0}'
        ), patch.object(reader.subprocess, "Popen") as launch:
            temporary.return_value.__enter__.return_value = output
            result = reader.diagnostic_probe(["/usr/bin/journalctl"], {}, "/synthetic", deadline=2, output_limit=5)
        launch.assert_not_called()
        kill.assert_called_once_with(12345, reader.signal.SIGKILL)
        reap.assert_called_once_with(12345, reader.os.WNOHANG)
        output.read.assert_called_once_with(5)
        return result, select

    def test_absolute_deadline_subtracts_startup_and_never_waits_for_reap(self):
        result, select = self.parent_observation(0.5)
        select.assert_called_once_with([41], [], [], 1.5)
        self.assertEqual(result["status"], "TIME_LIMIT")
        self.assertFalse(result["observerReaped"])

    def test_slow_start_cannot_restart_the_deadline_or_block_cleanup_on_reap(self):
        result, select = self.parent_observation(3)
        select.assert_not_called()
        self.assertEqual(result["status"], "TIME_LIMIT")
        self.assertFalse(result["observerReaped"])

    def test_output_limit_is_explicit_even_when_observer_exits_zero(self):
        result, select = self.parent_observation(0.5, data=b"12345", ready=True)
        self.assertEqual(result["status"], "OUTPUT_LIMIT")
        self.assertEqual(result["outputBytes"], 5)

    def test_unchanged_launch_time_is_excluded_but_metadata_and_processing_are_counted(self):
        with patch.object(reader.time, "monotonic", side_effect=[0, 2, 102, 105]):
            budget = reader.DiagnosticBudget({}, "/synthetic")
            budget.pause()
            budget.resume()
            budget.pause()
        self.assertEqual(budget.receipt["elapsedSeconds"], 5)

    def test_installed_support_missing_or_unsupported_does_not_install(self):
        for help_output in ("--user --unit", "--user --unit --since --until --lines --output --no-pager"):
            budget = Mock()
            budget.run.side_effect = [
                {"status": "STARTED", "output": "synthetic systemd"},
                {"status": "STARTED", "output": "synthetic journalctl"},
                {"status": "STARTED", "output": help_output},
            ]
            with self.subTest(help_output=help_output), patch.object(reader, "identity", return_value={}):
                result = reader.diagnostic_support(budget)
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(budget.run.call_count, 3)
        budget = Mock()
        budget.run.return_value = {"status": "UNAVAILABLE", "reason": "missing platform file"}
        with patch.object(reader, "identity", return_value={}):
            result = reader.diagnostic_support(budget)
        self.assertEqual(result["status"], "HOLD")
        budget.run.assert_called_once_with(["/usr/bin/systemctl", "--version"])

    def strict_observation(self, journal):
        commands = []
        started = {"status": "STARTED", "output": ""}
        def command(argv, environment, scratch, **kwargs):
            commands.append(argv)
            if argv == ["/usr/bin/bwrap", "--help"]:
                return {**started, "output": " ".join(reader.BWRAP_OPTIONS)}
            if argv[0] == "/usr/bin/systemd-run":
                return {"status": "UNAVAILABLE", "exitCode": 218, "output": ""}
            if argv[0] == "/usr/bin/journalctl":
                if isinstance(journal, Exception):
                    raise journal
                return journal
            if argv[:3] == ["/usr/bin/systemctl", "--user", "show"]:
                return {**started, "output": "ActiveState=inactive\nMainPID=0\nInvocationID=synthetic\n"}
            return started
        with tempfile.TemporaryDirectory() as scratch, patch.object(reader.os, "getuid", return_value=1001), patch.object(
            reader.os, "getgid", return_value=1001
        ), patch.object(reader, "secure_file", return_value={"sha256": reader.BWRAP_HASH}), patch.object(
            reader, "runtime_mounts", return_value=[]
        ), patch.object(reader, "diagnostic_support", return_value={"status": "SUPPORT_OBSERVED"}), patch.object(
            reader, "probe", side_effect=command
        ), patch.object(reader, "diagnostic_probe", side_effect=command):
            result = reader.strict_bwrap_probe({}, scratch)
        return result, commands

    def test_journal_is_before_stop_reset_and_exit_218_does_not_prove_cause_or_cleanup(self):
        result, commands = self.strict_observation({"status": "STARTED", "output": ""})
        journal_index = next(i for i, argv in enumerate(commands) if argv[0] == "/usr/bin/journalctl")
        stop_index = next(i for i, argv in enumerate(commands) if argv[:3] == ["/usr/bin/systemctl", "--user", "stop"])
        self.assertLess(journal_index, stop_index)
        launch = next(argv for argv in commands if argv[0] == "/usr/bin/systemd-run")
        self.assertEqual(sum(argv[0] == "/usr/bin/systemd-run" for argv in commands), 1)
        for value in reader.SERVICE_PROPERTIES + ["CapabilityBoundingSet=", "AmbientCapabilities="]:
            self.assertIn(f"--property={value}", launch)
        self.assertEqual(result["journal"]["status"], "EMPTY")
        self.assertIn("UNRESOLVED", result["underlyingCause"])
        self.assertFalse(result["cleanupVerified"])
        self.assertEqual(result["readerExecution"], "NOT_RELEASED")
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("InvocationID", commands[journal_index - 1][4])

    def test_diagnostic_exception_still_attempts_all_cleanup_without_retry(self):
        result, commands = self.strict_observation(ValueError("synthetic journal failure"))
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("synthetic journal failure", result["reason"])
        self.assertEqual([argv[2] for argv in commands[-3:]], ["stop", "show", "reset-failed"])
        self.assertEqual(sum(argv[0] == "/usr/bin/systemd-run" for argv in commands), 1)


if __name__ == "__main__":
    unittest.main()
