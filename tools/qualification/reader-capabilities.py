# SPDX-License-Identifier: AGPL-3.0-or-later
"""Probe existing unprivileged launch prerequisites, never a reader or target."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import resource
import re
import select
import signal
import stat
import uuid
import subprocess
import sys
import tempfile
import time


DRIVER = Path("/opt/hostedtoolcache/go/1.26.10/x64/bin/go")
DRIVER_HASH = "9c2a37ae5b21ba1d5a004bb9ab4d0c64de6fc5778e9d30487adccea62678b8b5"
OUTPUT_LIMIT = 65536
BWRAP = Path("/usr/bin/bwrap")
BWRAP_HASH = "a85b0ff8664c52ab923e0daf7e20cbc394272cd3831cc492ab144105d8091361"
BWRAP_OPTIONS = [
    "--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net",
    "--unshare-uts", "--uid", "--gid", "--cap-drop", "--clearenv",
    "--die-with-parent", "--new-session", "--ro-bind", "--dir", "--chdir",
]
SERVICE_PROPERTIES = [
    "MemoryMax=536870912", "CPUQuota=100%", "TasksMax=16",
    "RuntimeMaxSec=5s", "NoNewPrivileges=yes", "LimitCORE=0",
    "KillMode=control-group", "TimeoutStopSec=2s",
]


def identity(path):
    if not path.is_file():
        return {"path": str(path), "status": "ABSENT"}
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return {"path": str(path.resolve()), "bytes": path.stat().st_size, "sha256": digest}


def probe_limits(output_limit=OUTPUT_LIMIT):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (output_limit, output_limit))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def probe(command, environment, cwd):
    # Only fixed platform launchers and /usr/bin/true are operands. These limits
    # bound the probe, not the future reader's required aggregate resource tree.
    if any(not Path(path).is_file() for path in (command[0], "/usr/bin/true")):
        return {"command": command, "status": "UNAVAILABLE", "reason": "missing platform file"}
    with tempfile.TemporaryFile() as output:
        try:
            child = subprocess.Popen(
                command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, close_fds=True,
                start_new_session=True, preexec_fn=probe_limits,
            )
        except OSError as error:
            return {"command": command, "status": "UNAVAILABLE", "reason": str(error)}
        timed_out = False
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        output.seek(0)
        data = output.read(OUTPUT_LIMIT + 1)
        return {
            "command": command,
            "exitCode": child.returncode,
            "timedOut": timed_out,
            "outputBytes": len(data),
            "output": data[:OUTPUT_LIMIT].decode("utf-8", errors="replace"),
            "status": "STARTED" if child.returncode == 0 and not timed_out
            and len(data) < OUTPUT_LIMIT else "UNAVAILABLE",
        }


def diagnostic_worker(command, environment, cwd, output, control, output_limit):
    # A separate trusted observer process owns Popen and its potentially blocking
    # startup/reap. Its parent can kill this entire group without waiting on it.
    try:
        os.setpgid(0, 0)
        child = subprocess.Popen(
            command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
            stdout=output, stderr=subprocess.STDOUT, close_fds=True,
            preexec_fn=lambda: probe_limits(output_limit),
        )
        status = {"exitCode": child.wait()}
    except (OSError, ValueError) as error:
        status = {"reason": str(error)[:256]}
    os.write(control, json.dumps(status).encode())


def diagnostic_probe(command, environment, cwd, *, deadline, output_limit):
    result = {"command": command, "status": "TIME_LIMIT", "timedOut": True}
    with tempfile.TemporaryFile() as output:
        read_fd, write_fd = os.pipe()
        worker = None
        try:
            if time.monotonic() >= deadline:
                return result
            worker = os.fork()
            if worker == 0:
                try:
                    os.close(read_fd)
                    diagnostic_worker(command, environment, cwd, output, write_fd, output_limit)
                finally:
                    os._exit(0)
            os.close(write_fd)
            write_fd = None
            try:
                os.setpgid(worker, worker)
            except ProcessLookupError:
                pass
            seconds = deadline - time.monotonic()
            if seconds > 0 and select.select([read_fd], [], [], seconds)[0]:
                status = os.read(read_fd, 512)
                try:
                    result.update(json.loads(status))
                    result["timedOut"] = False
                    result["status"] = "STARTED" if result.get("exitCode") == 0 else "UNAVAILABLE"
                except (ValueError, TypeError):
                    result.update(status="OBSERVER_FAILED", timedOut=False)
        except OSError as error:
            result.update(status="UNAVAILABLE", reason=str(error))
        finally:
            if worker:
                try:
                    os.killpg(worker, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                # Never let an uninterruptible native process block service cleanup.
                result["observerReaped"] = os.waitpid(worker, os.WNOHANG)[0] == worker
            os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)
        output.seek(0)
        data = output.read(output_limit)
        result.update(outputBytes=len(data), output=data.decode("utf-8", errors="replace"))
        if time.monotonic() >= deadline:
            result.update(status="TIME_LIMIT", timedOut=True)
        elif len(data) >= output_limit:
            result["status"] = "OUTPUT_LIMIT"
        return result


class DiagnosticBudget:
    """One aggregate added-observation budget, excluding the unchanged launch."""
    def __init__(self, environment, cwd):
        self.environment = environment
        self.cwd = cwd
        self.receipt = {"wallLimitSeconds": 10, "outputLimitBytes": OUTPUT_LIMIT,
                        "recordLimit": 64, "elapsedSeconds": 0, "outputBytes": 0}
        self.mark = time.monotonic()

    def sync(self):
        now = time.monotonic()
        if self.mark is not None:
            self.receipt["elapsedSeconds"] += now - self.mark
            self.mark = now

    def pause(self):
        self.sync()
        self.mark = None

    def resume(self):
        self.mark = time.monotonic()

    def run(self, command):
        self.sync()
        seconds = 10 - self.receipt["elapsedSeconds"]
        remaining = OUTPUT_LIMIT - self.receipt["outputBytes"]
        if seconds <= 0 or remaining <= 0:
            return {"command": command, "status": "BUDGET_EXHAUSTED"}
        try:
            observation = diagnostic_probe(command, self.environment, self.cwd,
                                           deadline=self.mark + seconds, output_limit=remaining)
        finally:
            self.sync()
        self.receipt["outputBytes"] += observation.get("outputBytes", 0)
        if self.receipt["elapsedSeconds"] >= 10:
            observation["status"] = "TIME_LIMIT"
        return observation


def diagnostic_support(budget):
    result = {"status": "HOLD", "files": [identity(Path(path)) for path in (
        "/usr/bin/systemctl", "/usr/bin/journalctl", "/usr/bin/systemd-analyze")]}
    for name, command in (
        ("systemdVersion", ["/usr/bin/systemctl", "--version"]),
        ("journalVersion", ["/usr/bin/journalctl", "--version"]),
        ("journalHelp", ["/usr/bin/journalctl", "--help"]),
    ):
        result[name] = budget.run(command)
        if result[name]["status"] != "STARTED":
            result["reason"] = f"installed diagnostic support unavailable: {name}"
            return result
    required = {"--user", "--unit", "--since", "--until", "--lines", "--output", "--no-pager"}
    supported = set(re.findall(r"--[a-z][a-z-]*", result["journalHelp"]["output"]))
    if not required.issubset(supported) or "json" not in result["journalHelp"]["output"]:
        result["reason"] = "installed exact-user-unit JSON journal options not established"
        return result
    result["exit218Mapping"] = budget.run(["/usr/bin/systemd-analyze", "exit-status", "218"])
    result["mappingClaim"] = "Installed mapping if available, never the underlying cause."
    if budget.receipt["elapsedSeconds"] >= 10 or budget.receipt["outputBytes"] >= OUTPUT_LIMIT:
        result["reason"] = "added diagnostic budget exhausted during support preflight"
        return result
    result["status"] = "SUPPORT_OBSERVED"
    return result


def utc_observation_time():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")


def unit_journal(budget, unit, start, end):
    if not re.fullmatch(r"osv-synthetic-[0-9a-f]{32}\.service", unit):
        raise ValueError("invalid exact synthetic journal unit")
    result = budget.run([
        "/usr/bin/journalctl", "--user", f"--unit={unit}", f"--since={start}",
        f"--until={end}", "--lines=64", "--output=json", "--no-pager",
    ])
    # Journal content is inert artifact data. Keep only relevant fields, never
    # environment dumps or unrelated metadata, and never print manager messages.
    text = result.pop("output", "")
    result["observedOutputSha256"] = hashlib.sha256(text.encode()).hexdigest()
    if result["status"] != "STARTED":
        result["diagnostic"] = text
        return result
    if not text.strip():
        result["status"] = "EMPTY"
        return result
    allowed = {"__REALTIME_TIMESTAMP", "_SOURCE_REALTIME_TIMESTAMP", "_UID",
               "_SYSTEMD_USER_UNIT", "USER_UNIT", "UNIT", "INVOCATION_ID",
               "_SYSTEMD_INVOCATION_ID", "MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER",
               "CODE_FILE", "CODE_FUNC", "CODE_LINE", "ERRNO", "RESULT", "EXIT_CODE", "EXIT_STATUS"}
    try:
        records = [json.loads(line) for line in text.splitlines()]
        if len(records) > 64:
            result["status"] = "RECORD_LIMIT"
        elif any(not isinstance(record, dict) for record in records):
            result["status"] = "MALFORMED_JSON"
        else:
            result["records"] = [{key: value for key, value in record.items() if key in allowed}
                                 for record in records]
            result["status"] = "RECORDS_OBSERVED"
    except (ValueError, TypeError):
        result["status"] = "MALFORMED_JSON"
    return result


def secure_file(path):
    path = Path(path)
    resolved = path.resolve(strict=True)
    # Inspect both spellings: a safe target does not make a writable alias safe.
    for entry in set([path, *path.parents, resolved, *resolved.parents]):
        metadata = entry.lstat()
        if metadata.st_uid != 0 or (not stat.S_ISLNK(metadata.st_mode)
                and metadata.st_mode & 0o6022):
            raise ValueError(f"unsafe platform file or alias: {entry}")
    metadata = resolved.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"not a regular platform file: {resolved}")
    if "security.capability" in os.listxattr(resolved):
        raise ValueError(f"file capabilities present: {resolved}")
    return {**identity(resolved), "mode": oct(metadata.st_mode & 0o7777),
            "uid": metadata.st_uid, "gid": metadata.st_gid, "fileCapabilities": "ABSENT"}


def bwrap_command(mounts):
    command = [str(BWRAP), "--unshare-user", "--unshare-ipc", "--unshare-pid",
               "--unshare-net", "--unshare-uts", "--uid", "1001", "--gid", "1001",
               "--cap-drop", "ALL", "--clearenv", "--die-with-parent", "--new-session"]
    for mount in mounts:
        command.extend(["--ro-bind", mount["source"], mount["destination"]])
    return command + ["--dir", "/work", "--chdir", "/work", "--", "/probe/true"]


def runtime_mounts(environment, cwd):
    secure_file("/usr/bin/readelf")
    mounts = []
    pending = [(Path("/usr/bin/true"), "/probe/true")]
    seen = set()
    while pending:
        source, destination = pending.pop(0)
        if destination in seen:
            continue
        if len(seen) >= 8:
            raise ValueError("synthetic runtime closure exceeds eight files")
        seen.add(destination)
        metadata = secure_file(source)
        with source.open("rb") as executable:
            if executable.read(4) != b"\x7fELF":
                raise ValueError("synthetic runtime is not ELF")
        mounts.append({**metadata, "source": metadata["path"], "destination": destination})
        observation = probe(["/usr/bin/readelf", "--wide", "--program-headers",
                             "--dynamic", metadata["path"]], environment, cwd)
        if observation["status"] != "STARTED":
            raise ValueError(f"inert runtime metadata failed: {observation}")
        text = observation["output"]
        interpreters = re.findall(r"Requesting program interpreter: ([^\]]+)\]", text)
        if destination == "/probe/true" and len(interpreters) != 1:
            raise ValueError("expected one synthetic ELF interpreter")
        for interpreter in interpreters:
            if not re.fullmatch(r"/(?:lib64|lib/x86_64-linux-gnu)/ld-linux-x86-64\.so\.2", interpreter):
                raise ValueError("unrecognized synthetic interpreter")
            pending.append((Path(interpreter), interpreter))
        for name in re.findall(r"\(NEEDED\).*Shared library: \[([^\]]+)\]", text):
            if not re.fullmatch(r"(?:libc\.so\.6|ld-linux-x86-64\.so\.2)", name):
                raise ValueError(f"unrecognized synthetic runtime dependency: {name}")
            path = Path("/lib/x86_64-linux-gnu") / name
            pending.append((path, str(path)))
    return mounts


def process_state():
    fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    state = {key: fields[key].strip() for key in
             ("Uid", "Gid", "NoNewPrivs", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
    state.update(uid=os.getuid(), gid=os.getgid())
    state["cgroup"] = Path("/proc/self/cgroup").read_text()
    state["allowedCpus"] = fields.get("Cpus_allowed_list", "").strip()
    state["effectiveCgroupFiles"] = {}
    unified = [line[3:] for line in state["cgroup"].splitlines() if line.startswith("0::/")]
    if len(unified) == 1 and ".." not in Path(unified[0]).parts:
        group = Path("/sys/fs/cgroup") / unified[0].lstrip("/")
        for name in ("cgroup.controllers", "memory.max", "pids.max", "cpu.max", "cpuset.cpus.effective"):
            path = group / name
            state["effectiveCgroupFiles"][name] = path.read_text().strip() if path.is_file() else "ABSENT"
    return state


def synthetic_child(plan_path, receipt_path):
    receipt = {"readerExecution": "NOT_RELEASED", "targetAccessed": False}
    try:
        plan = json.loads(Path(plan_path).read_text())
        state = process_state()
        receipt["beforeLauncher"] = state
        if state["uid"] != 1001 or state["gid"] != 1001 or state["NoNewPrivs"] != "1":
            raise ValueError("effective identity/no-new-privileges mismatch")
        if any(int(state[key], 16) for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")):
            raise ValueError("effective capabilities not zero")
        if identity(DRIVER).get("sha256") != DRIVER_HASH:
            raise ValueError("final driver identity drift")
        if secure_file(BWRAP)["sha256"] != BWRAP_HASH:
            raise ValueError("final launcher identity drift")
        for mount in plan["mounts"]:
            if secure_file(mount["source"]) != {key: value for key, value in mount.items()
                                                if key not in ("source", "destination")}:
                raise ValueError("final runtime identity drift")
        command = bwrap_command(plan["mounts"])
        if command != plan["command"]:
            raise ValueError("synthetic command mismatch")
        receipt["command"] = command
        receipt["status"] = "PRELAUNCH_CHECKS_PASSED"
    except (OSError, ValueError, KeyError) as error:
        receipt.update(status="HOLD", reason=str(error))
    with Path(receipt_path).open("x") as output:
        json.dump(receipt, output, indent=2)
    if receipt["status"] != "PRELAUNCH_CHECKS_PASSED":
        return 1
    # The Python helper stays outside the synthetic filesystem and is replaced.
    # All service descriptors other than stdio are closed before the launcher.
    for descriptor in os.listdir("/proc/self/fd"):
        if int(descriptor) > 2:
            try:
                os.close(int(descriptor))
            except OSError:
                pass
    os.execve(str(BWRAP), command, {"LANG": "C"})


def strict_bwrap_probe(environment, scratch):
    result = {"status": "HOLD", "readerExecution": "NOT_RELEASED", "targetAccessed": False,
              "singleCpuPlacement": "UNPROVED", "requestedServiceProperties": SERVICE_PROPERTIES,
              "cleanupVerified": False, "cleanupCgroup": "UNPROVED",
              "underlyingCause": "UNRESOLVED; journal records require evidence-based attribution"}
    try:
        if os.getuid() != 1001 or os.getgid() != 1001:
            raise ValueError("synthetic caller must be UID/GID 1001/1001")
        result["launcher"] = secure_file(BWRAP)
        if result["launcher"]["sha256"] != BWRAP_HASH:
            raise ValueError("pinned launcher identity mismatch")
        for option in ("--version", "--help"):
            result[option] = probe([str(BWRAP), option], environment, scratch)
            if result[option]["status"] != "STARTED":
                raise ValueError(f"installed launcher {option} unavailable")
        supported = set(re.findall(r"--[a-z][a-z-]*", result["--help"]["output"]))
        if not set(BWRAP_OPTIONS).issubset(supported):
            raise ValueError(f"unsupported mandatory options: {sorted(set(BWRAP_OPTIONS) - supported)}")
        result["mounts"] = runtime_mounts(environment, scratch)
        result["command"] = bwrap_command(result["mounts"])
        budget = DiagnosticBudget(environment, scratch)
        result["diagnosticBudget"] = budget.receipt
        result["diagnosticSupport"] = diagnostic_support(budget)
        budget.pause()
        if (result["diagnosticSupport"]["status"] != "SUPPORT_OBSERVED"
                or budget.receipt["elapsedSeconds"] >= 10):
            result["reason"] = "exact-user-unit diagnostic support not established; no launch"
            return result
        plan = Path(scratch) / "synthetic-plan.json"
        receipt = Path(scratch) / "synthetic-child.json"
        plan.write_text(json.dumps({"mounts": result["mounts"], "command": result["command"]}))
        unit = f"osv-synthetic-{uuid.uuid4().hex}.service"
        result["unit"] = unit
        command = ["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--quiet",
                   f"--unit={unit}"]
        command += [f"--property={value}" for value in SERVICE_PROPERTIES]
        command += ["--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
                    "/usr/bin/env", "-i", "LANG=C",
                    "/usr/bin/python3", "-I", str(Path(__file__).resolve()),
                    "--synthetic-child", str(plan), str(receipt)]
        try:
            result["launchStartUtc"] = utc_observation_time()
            result["launch"] = probe(command, environment, scratch)
            result["launchEndUtc"] = utc_observation_time()
            result["service"] = probe([
                "/usr/bin/systemctl", "--user", "show", unit,
                "--property=NoNewPrivileges,MemoryMax,TasksMax,CPUQuotaPerSecUSec,RuntimeMaxUSec,"
                "ControlGroup,LimitCORE,KillMode,MainPID,Result,ExecMainCode,ExecMainStatus,InvocationID",
            ], environment, scratch)
            result["observationEndUtc"] = utc_observation_time()
            budget.resume()
            try:
                result["journal"] = unit_journal(budget, unit, result["launchStartUtc"],
                                                 result["observationEndUtc"])
            finally:
                budget.pause()
            if budget.receipt["elapsedSeconds"] >= 10:
                result["journal"]["status"] = "TIME_LIMIT"
            if receipt.is_file():
                result["child"] = json.loads(receipt.read_text())
        finally:
            # Each cleanup is attempted even if an earlier observation fails.
            try:
                result["cleanupStop"] = probe(["/usr/bin/systemctl", "--user", "stop", unit], environment, scratch)
            finally:
                try:
                    result["cleanupState"] = probe([
                        "/usr/bin/systemctl", "--user", "show", unit,
                        "--property=ActiveState,SubState,MainPID,ControlGroup",
                    ], environment, scratch)
                finally:
                    result["cleanupReset"] = probe([
                        "/usr/bin/systemctl", "--user", "reset-failed", unit,
                    ], environment, scratch)
        cleanup = result["cleanupState"].get("output", "").splitlines()
        result["unitInactiveObserved"] = "MainPID=0" in cleanup and "ActiveState=inactive" in cleanup
        group_lines = result.get("child", {}).get("beforeLauncher", {}).get("cgroup", "").splitlines()
        groups = [line[3:] for line in group_lines if line.startswith("0::/")]
        result["cleanupCgroup"] = "UNPROVED"
        if len(groups) == 1 and ".." not in Path(groups[0]).parts and groups[0].endswith("/" + unit):
            group = Path("/sys/fs/cgroup") / groups[0].lstrip("/")
            result["cleanupCgroup"] = (group / "cgroup.events").read_text() if group.exists() else "ABSENT"
        result["cleanupVerified"] = result["unitInactiveObserved"] and (
            result["cleanupCgroup"] == "ABSENT" or "populated 0" in result["cleanupCgroup"].splitlines()
        )
        result["status"] = "SYNTHETIC_LAUNCH_OBSERVED" if (
            result["launch"]["status"] == "STARTED"
            and result.get("child", {}).get("status") == "PRELAUNCH_CHECKS_PASSED"
            and result["cleanupVerified"]
            and result["journal"]["status"] == "RECORDS_OBSERVED"
        ) else "HOLD"
    except (OSError, ValueError, KeyError) as error:
        result["reason"] = str(error)
    return result


def observe():
    assert os.environ.get("GITHUB_ACTIONS") == "true", "Actions-only capability observation"
    driver = identity(DRIVER)
    matched = (
        os.environ.get("ImageOS") == "ubuntu26"
        and os.environ.get("ImageVersion") == "20261101.186.1"
        and driver.get("path") == str(DRIVER)
        and driver.get("bytes") == 15456399
        and driver.get("sha256") == DRIVER_HASH
    )
    result = {
        "schema": 1,
        "head": os.environ["QUAL_HEAD_SHA"],
        "run": os.environ["GITHUB_RUN_ID"],
        "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "job": os.environ["GITHUB_JOB"],
        "platform": {key: os.environ.get(key) for key in ("ImageOS", "ImageVersion")},
        "driver": driver,
        "acceptedIdentityMatches": matched,
        "launcherFiles": [identity(Path(path)) for path in (
            "/usr/bin/bwrap", "/usr/bin/nsjail", "/usr/bin/systemd-run", "/usr/bin/unshare",
        )],
        "identity": {"uid": os.getuid(), "gid": os.getgid()},
        "readerExecution": "NOT_RELEASED",
        "targetAccessed": False,
        "claim": "Prerequisite probes only; STARTED does not prove reader enforcement.",
        "unprovedControls": [
            "final immutable driver/input boundary and recheck",
            "single fixed archive member selection and noexec input",
            "zero capabilities, no-new-privileges and minimal filesystem/runtime mounts",
            "credential/socket isolation and inbound/outbound/metadata network denial",
            "effective aggregate memory/CPU/process, scratch, output and tree termination bounds",
            "all harmless boundary-negative controls before target parsing",
        ],
        "probes": {},
    }
    if not matched or os.getuid() == 0:
        result["stop"] = "accepted platform/driver mismatch or privileged caller"
        return result
    with tempfile.TemporaryDirectory(prefix="reader-prerequisites-") as scratch:
        # The user bus address is only a prerequisite of the trusted systemd
        # client. Its manager environment is NOT accepted as a reader boundary.
        environment = {"PATH": "/usr/bin:/bin", "HOME": scratch, "LANG": "C"}
        runtime = f"/run/user/{os.getuid()}"
        if Path(runtime).is_dir():
            environment["XDG_RUNTIME_DIR"] = runtime
            environment["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={runtime}/bus"
        result["probes"]["strictSyntheticBubblewrap"] = strict_bwrap_probe(environment, scratch)
    result["stop"] = "reader boundary not implemented or proved; do not invoke reader"
    return result


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--synthetic-child":
        sys.exit(synthetic_child(sys.argv[2], sys.argv[3]))
    observation = observe()
    with Path(sys.argv[1]).open("x") as output:
        json.dump(observation, output, indent=2)
        output.write("\n")
    # Probe output is artifact data only, never emitted as workflow commands.
    print("Reader prerequisite observation saved; reader execution NOT RELEASED.")
